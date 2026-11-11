"""K-2: the SSM client behind ``trust_distribution.ParameterStore`` (decision-authority) for the
operator-assertion trust document v2 (D16-C, 2026-11-11). PREPARED, NOT WIRED: nothing
composes it, trust v2 stays disconnected from the live Decision Authority and the runtimes,
and the production cut-over is separately gated (after PV-K1 and D-1).

Structural match of the protocol (the packages share no code, F8): ``get``, ``put`` and
``history``. Two modes, chosen at construction:

* ``workload`` (runtimes, Decision Authority): ``get`` only. ``put`` and ``history`` raise
  before any SDK call: the workload role's IAM also denies them (``k2_trust``), this is the
  second, local barrier.
* ``publisher`` (the customer's trust-publisher role only): ``get``, ``put`` (overwrite,
  ``String``), ``history`` (every value the parameter has held, all pages).

Both are pinned to EXACTLY one parameter name of the form
``/panasa/<deployment>/operator-assertion-trust``; any other name is refused. Values are
never logged; errors are reason codes."""

import re
from typing import Any, Final, Literal

from panasa_providers_aws import _sdk

PARAMETER_NAME: Final = re.compile(r"^/panasa/[a-z0-9][a-z0-9-]{0,62}/operator-assertion-trust$")
MAX_VALUE_BYTES: Final = 4096  # SSM Standard tier; the document limit is enforced by trust_v2
MAX_HISTORY_PAGES: Final = 100


class TrustStoreError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(f"trust store: {reason}")
        self.reason = reason


class SsmParameterStore:
    def __init__(
        self, ssm_client: Any, name: str, *, mode: Literal["workload", "publisher"]
    ) -> None:
        if not PARAMETER_NAME.fullmatch(name):
            raise TrustStoreError("parameter_name_not_allowed")
        self._ssm = ssm_client
        self._name = name
        self._mode = mode

    def _pinned(self, name: str) -> None:
        if name != self._name:
            raise TrustStoreError("parameter_name_not_allowed")

    def get(self, name: str) -> str:
        self._pinned(name)
        try:
            value = self._ssm.get_parameter(Name=name)["Parameter"]["Value"]
        except Exception as exc:
            raise TrustStoreError(_sdk.error_code(exc) or "ssm_unreachable") from None
        if not isinstance(value, str):
            raise TrustStoreError("invalid_ssm_response")
        return value

    def put(self, name: str, value: str) -> int:
        self._pinned(name)
        if self._mode != "publisher":
            raise TrustStoreError("read_only")
        if len(value.encode("utf-8")) > MAX_VALUE_BYTES:
            raise TrustStoreError("value_too_large")
        try:
            response = self._ssm.put_parameter(
                Name=name, Value=value, Type="String", Overwrite=True, Tier="Standard"
            )
        except Exception as exc:
            raise TrustStoreError(_sdk.error_code(exc) or "ssm_unreachable") from None
        return int(response["Version"])

    def history(self, name: str) -> list[str]:
        self._pinned(name)
        if self._mode != "publisher":
            raise TrustStoreError("read_only")
        values: list[str] = []
        token: str | None = None
        try:
            for _ in range(MAX_HISTORY_PAGES):
                kwargs: dict[str, Any] = {"Name": name, "MaxResults": 50}
                if token:
                    kwargs["NextToken"] = token
                page = self._ssm.get_parameter_history(**kwargs)
                values.extend(str(p["Value"]) for p in page.get("Parameters", []))
                token = page.get("NextToken")
                if not token:
                    return values
        except Exception as exc:
            raise TrustStoreError(_sdk.error_code(exc) or "ssm_unreachable") from None
        raise TrustStoreError("history_too_long")


__all__ = ["PARAMETER_NAME", "SsmParameterStore", "TrustStoreError"]
