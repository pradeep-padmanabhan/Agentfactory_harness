"""Catalog references used by capability contracts (draft.8).

Moved from ``config.catalog`` (still re-exported there, unchanged) so capability contracts
(guardrails, RAG) can name the exact customer resource without importing ``config``.
"""

from typing import Annotated

from pydantic import StringConstraints

from panasa_runtime_core.contracts.common import CoreModel, Identifier

ProviderRef = Annotated[
    str, StringConstraints(min_length=1, max_length=512, pattern=r"^[A-Za-z0-9][\x21-\x7e]*$")
]
"""Opaque provider reference (ARN, id, resource name). Printable ASCII, no spaces."""


class KnowledgeBaseRef(CoreModel):
    kb_id: Identifier
    provider_kb_ref: ProviderRef
    """e.g. the Bedrock knowledge-base id the legacy runtime resolved at startup."""


class GuardrailRef(CoreModel):
    policy_id: Identifier
    provider_guardrail_ref: ProviderRef
    provider_guardrail_version: Annotated[str, StringConstraints(min_length=1, max_length=64)]
