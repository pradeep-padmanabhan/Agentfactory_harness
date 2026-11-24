"""D16F F6 (F6-D3, AR-1124-1): the gate in front of the real-AWS security acceptance suite
(``test_f6_security_live.py``). The suite runs ONLY when every condition holds; otherwise it
is refused with a reason code. The refusals are tested locally (``test_f6_live_refusals.py``),
so the suite can be prepared without ever contacting AWS.

Conditions (all required):

* ``PANASA_LIVE_ACCEPTANCE=f6`` (an explicit opt-in, not merely a configuration file);
* ``PANASA_F6_LIVE_CONFIG`` names a readable JSON configuration (below);
* the configuration names ONE non-production account (``environment`` is ``nonprod``, ``dev``
  or ``test``; ``account_id`` is 12 digits) and an ``approval_ref`` for the separate approval;
* every principal has its OWN credential profile: ``publisher``, ``runtime_a``,
  ``runtime_b``, ``approval_writer``, ``outsider`` (no two principals share a profile);
* no ambient credential variables are set (``AWS_ACCESS_KEY_ID``, ``AWS_SECRET_ACCESS_KEY``,
  ``AWS_SESSION_TOKEN``, ``AWS_PROFILE``): every call names its principal's profile.

At run time each profile's STS identity must be in ``account_id`` (checked by the suite before
any other call; a mismatch stops the run).

Configuration::

    {
      "environment": "nonprod", "account_id": "111111111111", "region": "eu-west-2",
      "approval_ref": "CHG-....",
      "bucket": "panasa-nonprod-artifacts-111111111111",
      "tenants": {"a": "acceptance-a", "b": "acceptance-b"},
      "tenant_kms_keys": {"a": "arn:aws:kms:...", "b": "arn:aws:kms:..."},
      "activation_table": "panasa-nonprod-activations",
      "runner_in_vpc": false,
      "profiles": {"publisher": "...", "runtime_a": "...", "runtime_b": "...",
                   "approval_writer": "...", "outsider": "..."},
      "break_glass_profile": null,
      "tenant_runtime": null
    }

``runner_in_vpc``: the bucket only admits the publisher and runtimes through the S3 gateway
endpoint, so the separation tests need a runner INSIDE the VPC, and the endpoint test needs one
OUTSIDE it (two runs). ``break_glass_profile`` (optional) enables the governance-bypass check.
``tenant_runtime`` (optional: ``{"chat_url": ..., "token_file": ...,
"service_restart_profile": ...}``) enables the end-to-end revocation and restart check."""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

ENABLE: Final = "PANASA_LIVE_ACCEPTANCE"
CONFIG: Final = "PANASA_F6_LIVE_CONFIG"
PRINCIPALS: Final = ("publisher", "runtime_a", "runtime_b", "approval_writer", "outsider")
NONPRODUCTION: Final = frozenset({"nonprod", "dev", "test"})
AMBIENT: Final = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE")
_ACCOUNT: Final = re.compile(r"^[0-9]{12}$")


class AcceptanceRefusedError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class LiveConfig:
    data: dict[str, Any]

    @property
    def account_id(self) -> str:
        return str(self.data["account_id"])

    def profile(self, principal: str) -> str:
        return str(self.data["profiles"][principal])


def load_live_config(env: Mapping[str, str]) -> LiveConfig:
    """Raises ``AcceptanceRefusedError`` with a reason code unless every condition holds."""
    if env.get(ENABLE) != "f6":
        raise AcceptanceRefusedError("not_enabled")
    if any(env.get(name) for name in AMBIENT):
        raise AcceptanceRefusedError("ambient_credentials_present")
    path = env.get(CONFIG, "")
    if not path:
        raise AcceptanceRefusedError("config_missing")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError:
        raise AcceptanceRefusedError("config_unreadable") from None
    except ValueError:
        raise AcceptanceRefusedError("config_malformed") from None
    if not isinstance(data, dict):
        raise AcceptanceRefusedError("config_malformed")
    if data.get("environment") not in NONPRODUCTION:
        raise AcceptanceRefusedError("environment_not_nonproduction")
    if not _ACCOUNT.fullmatch(str(data.get("account_id", ""))):
        raise AcceptanceRefusedError("account_id_invalid")
    if not data.get("approval_ref"):
        raise AcceptanceRefusedError("approval_ref_missing")
    profiles = data.get("profiles")
    if not isinstance(profiles, dict) or any(not profiles.get(p) for p in PRINCIPALS):
        raise AcceptanceRefusedError("profiles_incomplete")
    if len({profiles[p] for p in PRINCIPALS}) != len(PRINCIPALS):
        raise AcceptanceRefusedError("profiles_shared")
    for key in ("region", "bucket", "tenants", "tenant_kms_keys", "activation_table"):
        if not data.get(key):
            raise AcceptanceRefusedError(f"missing:{key}")
    return LiveConfig(data)
