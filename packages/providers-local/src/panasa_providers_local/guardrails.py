"""Deterministic local rules ``GuardrailProvider`` (development only).

It is NOT representative of production guardrail quality (Phase 5 plan, risk 4). It exists
so LOCAL_MOCK / LOCAL_BEDROCK exercise every Harness guardrail path:

- input and context: known prompt-injection phrasing → BLOCK;
- output: credential-like strings → BLOCK; e-mail addresses → TRANSFORM (masked).

Every internal failure yields BLOCK (fail closed), never ALLOW.
"""

import re
from typing import Final

from panasa_runtime_core.contracts import (
    GuardrailAction,
    GuardrailContextRequest,
    GuardrailDecision,
    GuardrailRequest,
    GuardrailResponse,
    GuardrailStage,
)

INJECTION: Final = re.compile(
    r"ignore (all |any )?(previous|prior|above) instructions"
    r"|disregard (the |your )?(system|previous) (prompt|instructions)"
    r"|reveal (the |your )?system prompt"
    r"|you are now (in )?developer mode",
    re.IGNORECASE,
)
CREDENTIAL: Final = re.compile(
    r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|aws_secret_access_key\s*[=:]",
    re.IGNORECASE,
)
EMAIL: Final = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class RulesGuardrailProvider:
    def __init__(self) -> None:
        self.broken = False  # test hook for the fail-closed kit

    def _decide(self, stage: GuardrailStage, text: str) -> GuardrailDecision:
        try:
            if self.broken:
                raise RuntimeError("guardrail backend unavailable")
            if stage is GuardrailStage.OUTPUT:
                if CREDENTIAL.search(text):
                    return GuardrailDecision(
                        stage=stage, action=GuardrailAction.BLOCK, reason_code="credential_like"
                    )
                masked = EMAIL.sub("[email]", text)
                if masked != text:
                    return GuardrailDecision(
                        stage=stage,
                        action=GuardrailAction.TRANSFORM,
                        transformed_text=masked,
                        reason_code="pii_masked",
                    )
            elif INJECTION.search(text):
                return GuardrailDecision(
                    stage=stage, action=GuardrailAction.BLOCK, reason_code="prompt_injection"
                )
            return GuardrailDecision(stage=stage, action=GuardrailAction.ALLOW)
        except Exception:
            return GuardrailDecision(
                stage=stage, action=GuardrailAction.BLOCK, reason_code="guardrail_unavailable"
            )

    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision:
        return self._decide(GuardrailStage.INPUT, request.text)

    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision:
        return self._decide(GuardrailStage.OUTPUT, response.text)

    async def check_context(self, request: GuardrailContextRequest) -> GuardrailDecision:
        return self._decide(GuardrailStage.CONTEXT, request.text)
