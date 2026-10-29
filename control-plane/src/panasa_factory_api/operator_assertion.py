"""Signed human operator assertions (D16-C D-1): the Factory side.

The Factory is the deployment's authentication boundary. Only AFTER it has authenticated
the human and checked their review grant (and separation of duties) does it sign a ``pa1``
assertion for exactly one decision (Core ``contracts.operator_assertion``): this tenant,
agent and version, this action and resource, this decision (and run and tool), this verified
subject, valid for at most 60 s, with a fresh single-use nonce. The runtime verifies it with
the PUBLIC key only and re-checks the grant itself.

Key management (``Signer``):

* ``FileKeyRing`` (LOCAL_MOCK / PET): one Ed25519 key ring per Factory deployment in the
  Factory's data directory, owner-only files. Its issuer is unique to the deployment
  (``panasa-factory:<random id>``), and its keys are distinct from the tenant delegation
  key and the ``fp1`` principal key: a separate trust boundary.
* Rotation: ``rotate`` makes a new current key and keeps the previous public keys trusted;
  ``retire`` removes a non-current key from the published trust document. The supervisor
  republishes the trust document to every runtime it manages.
* Production: the private key lives in the customer's key store (KMS/HSM or Secrets
  Manager) behind the same ``Signer`` protocol; that adapter is open (PV).
"""

import contextlib
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Final, Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.contracts.operator_assertion import (
    MAX_LIFETIME_SECONDS,
    OperatorAction,
    OperatorAssertionClaims,
    assemble,
    audience,
    encode_payload,
    signing_input,
)

LIFETIME_SECONDS: Final = MAX_LIFETIME_SECONDS  # 60 s, never longer than Core accepts
STATE_FILE: Final = "state.json"
TRUST_FILE: Final = "operator_assertion_trust.json"
"""Read by the runtime (``panasa_providers_local.operator_assertion.TRUST_FILE``)."""


class Signer(Protocol):
    @property
    def issuer(self) -> str: ...

    @property
    def current_kid(self) -> str: ...

    def sign(self, message: bytes) -> tuple[str, bytes]:
        """``(kid, signature)`` with the CURRENT key."""
        ...

    def trust_document(self) -> dict[str, Any]:
        """``{"issuer", "keys": {kid: public PEM}}``: every key a runtime should accept."""
        ...


def _owner_only(path: Path) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


class FileKeyRing:
    def __init__(self, folder: Path) -> None:
        self._folder = folder
        self._lock = threading.Lock()
        with self._lock:
            self._ensure()

    # --- state --------------------------------------------------------------------------

    def _state_path(self) -> Path:
        return self._folder / STATE_FILE

    def _read(self) -> dict[str, Any]:
        state: dict[str, Any] = json.loads(self._state_path().read_text(encoding="utf-8"))
        return state

    def _write(self, state: dict[str, Any]) -> None:
        temporary = self._folder / f".{STATE_FILE}.tmp"
        temporary.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
        _owner_only(temporary)
        os.replace(temporary, self._state_path())

    def _new_key(self) -> str:
        kid = f"oa-{int(time.time())}-{secrets.token_hex(4)}"
        private = ed25519.Ed25519PrivateKey.generate()
        path = self._folder / f"{kid}.pem"
        path.write_bytes(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        _owner_only(path)
        return kid

    def _ensure(self) -> None:
        self._folder.mkdir(parents=True, exist_ok=True)
        if self._state_path().exists():
            return
        kid = self._new_key()
        self._write(
            {
                "issuer": f"panasa-factory:{secrets.token_hex(8)}",
                "current": kid,
                "accepted": [kid],
            }
        )

    def _private(self, kid: str) -> ed25519.Ed25519PrivateKey:
        key = serialization.load_pem_private_key(
            (self._folder / f"{kid}.pem").read_bytes(), password=None
        )
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise ValueError("operator assertion key is not Ed25519")
        return key

    # --- Signer -------------------------------------------------------------------------

    @property
    def issuer(self) -> str:
        return str(self._read()["issuer"])

    @property
    def current_kid(self) -> str:
        return str(self._read()["current"])

    def sign(self, message: bytes) -> tuple[str, bytes]:
        with self._lock:
            kid = str(self._read()["current"])
            return kid, self._private(kid).sign(message)

    def trust_document(self) -> dict[str, Any]:
        with self._lock:
            state = self._read()
            keys = {}
            for kid in state["accepted"]:
                public = (
                    self._private(kid)
                    .public_key()
                    .public_bytes(
                        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                    )
                )
                keys[kid] = public.decode("ascii")
            return {"issuer": state["issuer"], "keys": keys}

    # --- rotation -----------------------------------------------------------------------

    def rotate(self) -> str:
        """A new current key; the previous ones stay accepted until retired."""
        with self._lock:
            state = self._read()
            kid = self._new_key()
            state["current"] = kid
            state["accepted"] = [*state["accepted"], kid][-4:]
            self._write(state)
            return kid

    def retire(self, kid: str) -> None:
        """Stop accepting a non-current key (its private key file is deleted)."""
        with self._lock:
            state = self._read()
            if kid == state["current"]:
                raise ValueError("the current key cannot be retired")
            state["accepted"] = [k for k in state["accepted"] if k != kid]
            self._write(state)
            with contextlib.suppress(OSError):
                (self._folder / f"{kid}.pem").unlink()


def mint(
    signer: Signer,
    *,
    tenant_id: str,
    agent_id: str,
    version: int,
    subject: str,
    action: OperatorAction,
    resource: str,
    decision: str,
    run_id: str | None = None,
    tool_name: str | None = None,
    now: float | None = None,
) -> str:
    """One assertion for exactly one decision. Call ONLY after authentication, the grant
    check and the separation-of-duties check."""
    issued = int(time.time() if now is None else now)
    # the kid is bound into the signed payload, so it is read before signing
    claims = OperatorAssertionClaims(
        kid=signer.current_kid,
        iss=signer.issuer,
        aud=audience(tenant_id, agent_id),
        t=tenant_id,
        a=agent_id,
        v=version,
        sub=subject,
        act=action,
        res=resource,
        dec=decision,
        run=run_id,
        tool=tool_name,
        iat=issued,
        exp=issued + LIFETIME_SECONDS,
        n=secrets.token_urlsafe(24),
    )
    payload = encode_payload(claims)
    used, signature = signer.sign(signing_input(payload))
    if used != claims.kid:
        raise ValueError("the signing key changed while minting; retry")
    return assemble(payload, signature)


def write_trust(signer: Signer, data_dir: Path) -> None:
    """Publish the trust document (public keys only) into one runtime's data directory."""
    target = data_dir / TRUST_FILE
    temporary = data_dir / f".{TRUST_FILE}.tmp"
    temporary.write_text(json.dumps(signer.trust_document(), sort_keys=True), encoding="utf-8")
    os.replace(temporary, target)


__all__ = ["LIFETIME_SECONDS", "TRUST_FILE", "FileKeyRing", "Signer", "mint", "write_trust"]
