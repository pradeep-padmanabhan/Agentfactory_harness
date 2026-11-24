"""K2E2-N2 (D16-C, 2026-11-14): DETECTION of tampering with the emergency-reset evidence by a
privileged database principal: the migration role (which owns the objects and can disable
triggers, TRUNCATE, alter tables or replace functions) or a superuser. PREVENTION against those
principals is impossible inside PostgreSQL; ownership is unchanged (a separate architecture
decision). Tested on disposable databases only.

The monitor runs as the READ-ONLY operations role (``panasa_ops``: ``pg_read_all_data``,
BYPASSRLS, read-only transactions), never with migration or runtime credentials, and checks:

1. **Structure against a baseline** (``EvidenceFingerprint``): columns, constraints, indexes,
   triggers (definition AND enabled state), row-security flags and policies, rules, ownership,
   and every 0025 function's definition, SECURITY DEFINER flag and settings. Grants are
   normalised into principal CLASSES (owner, a known group, a registered individual / updater /
   exporter), so legitimate registrations do not change the fingerprint, while a grant to any
   other principal is a finding. The baseline is captured right after activation (DB-A) and
   kept OUTSIDE the database (the customer's immutable store), so the migration role cannot
   rewrite it.
2. **Live state:** every evidence trigger exists and is enabled.
3. **Internal consistency:** every history row equals its outbox body (``to_jsonb`` text) and
   every outbox row has its history row and vice versa; every floor, reset request and root
   revocation has its history; a reset request's history is present.
4. **External continuity:** every record already in the external immutable copy (seq, digest
   per tenant/environment) is still in the outbox with the same digest; the outbox identity was
   not reset below the external maximum.

Truncation, trigger disabling and re-enabling around an update, and replaced functions are
therefore detected by at least one check, provided the baseline and the external copy are out
of the migration role's reach (acceptance packages 3 and 7)."""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Final

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.settings import DatabaseSettings

SCHEMA: Final = "panasa"
EVIDENCE_TABLES: Final = (
    "trust_version_floors",
    "trust_version_floor_history",
    "trust_updaters",
    "trust_root_revocations",
    "trust_floor_reset_requests",
    "trust_security_admins",
    "trust_security_admin_scopes",
    "trust_audit_outbox",
    "trust_audit_exporters",
    "trust_identity_assertions",
)
EVIDENCE_TRIGGERS: Final = (
    ("trust_version_floor_history", "history_append_only"),
    ("trust_version_floor_history", "history_identity"),
    ("trust_version_floor_history", "history_outbox"),
    ("trust_root_revocations", "revocations_append_only"),
    ("trust_identity_assertions", "assertions_append_only"),
    ("trust_floor_reset_requests", "reset_requests_guard"),
    ("trust_audit_outbox", "outbox_guard"),
)
EVIDENCE_FUNCTIONS: Final = (
    "_append_only",
    "_reset_request_guard",
    "_history_identity",
    "_history_outbox",
    "_outbox_guard",
    "_is_secadmin",
    "_secadmin_person",
    "_is_provisioner",
    "_is_exporter",
    "_updater_scope",
    "trust_floor_state",
    "trust_updater_view",
    "raise_trust_floor",
    "register_trust_updater",
    "register_security_administrator",
    "deregister_security_administrator",
    "request_trust_floor_reset",
    "cancel_trust_floor_reset",
    "approve_trust_floor_reset",
    "register_trust_audit_exporter",
    "trust_audit_pending",
    "acknowledge_trust_audit",
)
KNOWN_GROUPS: Final = frozenset(
    {
        "panasa_secadmin",
        "panasa_provisioner",
        "panasa_runtime",
        "panasa_decider",
        "panasa_factory",
        "panasa_record_relay",
    }
)


@dataclass(frozen=True, slots=True)
class IntegrityFinding:
    code: str  # structure_changed | object_missing | object_added | trigger_disabled |
    #           trigger_missing | unexpected_grantee | history_diverges_from_outbox |
    #           history_without_outbox | outbox_without_history | evidence_without_history |
    #           external_record_missing | external_record_replaced | identity_reset
    subject: str  # object name or "<tenant>/<environment>#<seq>"; never row content
    detail: str = ""


@dataclass(frozen=True)
class EvidenceFingerprint:
    objects: dict[str, str]  # "kind:name" -> sha256 of its canonical definition

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.to_json().encode("utf-8")).hexdigest()

    def to_json(self) -> str:
        return json.dumps({"objects": self.objects}, sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, text: str) -> "EvidenceFingerprint":
        data = json.loads(text)
        return cls({str(k): str(v) for k, v in data["objects"].items()})


@dataclass
class IntegrityReport:
    fingerprint: EvidenceFingerprint
    findings: list[IntegrityFinding] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.findings


def _h(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


async def _registered(connection: Any) -> dict[str, str]:
    rows = await connection.fetch(
        "SELECT login::text AS r, 'registered_admin' AS c FROM panasa.trust_security_admins "
        "WHERE deregistered_at IS NULL "
        "UNION ALL SELECT role_name::text, 'registered_updater' FROM panasa.trust_updaters "
        "UNION ALL SELECT role_name::text, 'registered_exporter' FROM panasa.trust_audit_exporters"
    )
    return {r["r"]: r["c"] for r in rows}


def _classify(grantee: str, owner: str, registered: dict[str, str]) -> str:
    if grantee == owner:
        return "owner"
    if grantee in KNOWN_GROUPS or grantee == "PUBLIC":
        return grantee
    if grantee in registered:
        return registered[grantee]
    return "UNEXPECTED"


async def _acl(
    connection: Any, acl_sql: str, oid: int, owner: str, registered: dict[str, str]
) -> tuple[list[tuple[str, str]], list[str]]:
    rows = await connection.fetch(
        "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS g, "  # noqa: S608 - acl_sql is a fixed internal catalogue query; oid bound
        f"a.privilege_type AS p FROM aclexplode(({acl_sql})) a",
        oid,
    )
    classes = sorted({(_classify(r["g"], owner, registered), r["p"]) for r in rows})
    unexpected = sorted(
        {r["g"] for r in rows if _classify(r["g"], owner, registered) == "UNEXPECTED"}
    )
    return classes, unexpected


async def capture(
    connection: Any,
) -> tuple[EvidenceFingerprint, list[IntegrityFinding]]:
    """The structural fingerprint of the 0025 evidence objects, plus live findings (disabled or
    missing triggers, grants to unexpected principals). Read-only catalog queries."""
    findings: list[IntegrityFinding] = []
    objects: dict[str, str] = {}
    registered = await _registered(connection)
    for table in EVIDENCE_TABLES:
        rel = await connection.fetchrow(
            "SELECT c.oid, pg_get_userbyid(c.relowner) AS owner, c.relrowsecurity, "
            "c.relforcerowsecurity, c.relkind FROM pg_class c JOIN pg_namespace n "
            "ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relname = $2",
            SCHEMA,
            table,
        )
        if rel is None:
            findings.append(IntegrityFinding("object_missing", f"table:{table}"))
            continue
        oid, owner = rel["oid"], rel["owner"]
        columns = await connection.fetch(
            "SELECT attname, format_type(atttypid, atttypmod) AS t, attnotnull, attidentity, "
            "pg_get_expr(d.adbin, d.adrelid) AS dflt FROM pg_attribute a LEFT JOIN pg_attrdef d "
            "ON d.adrelid = a.attrelid AND d.adnum = a.attnum WHERE a.attrelid = $1 "
            "AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
            oid,
        )
        constraints = await connection.fetch(
            "SELECT conname, pg_get_constraintdef(oid) AS d FROM pg_constraint "
            "WHERE conrelid = $1 ORDER BY conname",
            oid,
        )
        indexes = await connection.fetch(
            "SELECT pg_get_indexdef(indexrelid) AS d FROM pg_index WHERE indrelid = $1 ORDER BY 1",
            oid,
        )
        triggers = await connection.fetch(
            "SELECT tgname, tgenabled::text AS tgenabled, pg_get_triggerdef(oid) AS d "
            "FROM pg_trigger WHERE tgrelid = $1 AND NOT tgisinternal ORDER BY tgname",
            oid,
        )
        policies = await connection.fetch(
            "SELECT polname, polcmd, polpermissive, polroles::regrole[]::text[] AS roles, "
            "pg_get_expr(polqual, polrelid) AS q, pg_get_expr(polwithcheck, polrelid) AS w "
            "FROM pg_policy WHERE polrelid = $1 ORDER BY polname",
            oid,
        )
        rules = await connection.fetch(
            "SELECT rulename, pg_get_ruledef(oid) AS d FROM pg_rewrite WHERE ev_class = $1 "
            "ORDER BY rulename",
            oid,
        )
        acl, unexpected = await _acl(
            connection, "SELECT relacl FROM pg_class WHERE oid = $1", oid, owner, registered
        )
        for grantee in unexpected:
            findings.append(IntegrityFinding("unexpected_grantee", f"table:{table}", grantee))
        objects[f"table:{table}"] = _h(
            {
                "owner": owner,
                "rls": [rel["relrowsecurity"], rel["relforcerowsecurity"]],
                "kind": rel["relkind"],
                "columns": [dict(r) for r in columns],
                "constraints": [dict(r) for r in constraints],
                "indexes": [r["d"] for r in indexes],
                "policies": [dict(r) for r in policies],
                "rules": [dict(r) for r in rules],
                "acl": acl,
            }
        )
        for t in triggers:
            objects[f"trigger:{table}.{t['tgname']}"] = _h([t["d"], t["tgenabled"]])
        present = {t["tgname"]: t["tgenabled"] for t in triggers}
        for t_table, name in EVIDENCE_TRIGGERS:
            if t_table != table:
                continue
            if name not in present:
                findings.append(IntegrityFinding("trigger_missing", f"{table}.{name}"))
            elif present[name] != "O":
                findings.append(
                    IntegrityFinding("trigger_disabled", f"{table}.{name}", present[name])
                )
    functions = await connection.fetch(
        "SELECT p.oid, p.proname, pg_get_function_identity_arguments(p.oid) AS args, "
        "pg_get_functiondef(p.oid) AS d, p.prosecdef, p.proconfig, "
        "pg_get_userbyid(p.proowner) AS owner FROM pg_proc p JOIN pg_namespace n "
        "ON n.oid = p.pronamespace WHERE n.nspname = $1 AND p.proname = ANY($2::text[]) "
        "ORDER BY p.proname, args",
        SCHEMA,
        list(EVIDENCE_FUNCTIONS),
    )
    seen = set()
    for f in functions:
        seen.add(f["proname"])
        acl, unexpected = await _acl(
            connection,
            "SELECT proacl FROM pg_proc WHERE oid = $1",
            f["oid"],
            f["owner"],
            registered,
        )
        name = f"{f['proname']}({f['args']})"
        for grantee in unexpected:
            findings.append(IntegrityFinding("unexpected_grantee", f"function:{name}", grantee))
        objects[f"function:{name}"] = _h([f["d"], f["prosecdef"], f["proconfig"], f["owner"], acl])
    for missing in sorted(set(EVIDENCE_FUNCTIONS) - seen):
        findings.append(IntegrityFinding("object_missing", f"function:{missing}"))
    return EvidenceFingerprint(objects), findings


def compare(baseline: EvidenceFingerprint, current: EvidenceFingerprint) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    for key in sorted(set(baseline.objects) | set(current.objects)):
        if key not in current.objects:
            findings.append(IntegrityFinding("object_missing", key))
        elif key not in baseline.objects:
            findings.append(IntegrityFinding("object_added", key))
        elif baseline.objects[key] != current.objects[key]:
            findings.append(IntegrityFinding("structure_changed", key))
    return findings


async def consistency(connection: Any) -> list[IntegrityFinding]:
    """Cross-checks between the evidence tables (no row content is reported)."""
    findings: list[IntegrityFinding] = []
    checks = (
        (
            "history_diverges_from_outbox",
            "SELECT h.tenant_id || '/' || h.environment || '#h' || h.id AS s "
            "FROM panasa.trust_version_floor_history h JOIN panasa.trust_audit_outbox o "
            "ON o.history_id = h.id WHERE to_jsonb(h)::text <> o.body",
        ),
        (
            "history_without_outbox",
            "SELECT h.tenant_id || '/' || h.environment || '#h' || h.id FROM "
            "panasa.trust_version_floor_history h WHERE NOT EXISTS (SELECT 1 FROM "
            "panasa.trust_audit_outbox o WHERE o.history_id = h.id)",
        ),
        (
            "outbox_without_history",
            "SELECT o.tenant_id || '/' || o.environment || '#' || o.seq FROM "
            "panasa.trust_audit_outbox o WHERE NOT EXISTS (SELECT 1 FROM "
            "panasa.trust_version_floor_history h WHERE h.id = o.history_id)",
        ),
        (
            "evidence_without_history",
            "SELECT 'floor:' || f.tenant_id || '/' || f.environment FROM "
            "panasa.trust_version_floors f WHERE NOT EXISTS (SELECT 1 FROM "
            "panasa.trust_version_floor_history h WHERE h.tenant_id = f.tenant_id AND "
            "h.environment = f.environment) "
            "UNION ALL SELECT 'request:' || r.request_id FROM panasa.trust_floor_reset_requests r "
            "WHERE NOT EXISTS (SELECT 1 FROM panasa.trust_version_floor_history h WHERE "
            "h.request_id = r.request_id AND h.action = 'reset_requested') "
            "UNION ALL SELECT 'revocation:' || v.tenant_id || '/' || v.environment || '/' || "
            "v.key_id FROM panasa.trust_root_revocations v WHERE NOT EXISTS (SELECT 1 FROM "
            "panasa.trust_version_floor_history h WHERE h.tenant_id = v.tenant_id AND "
            "h.environment = v.environment AND h.request_id = v.request_id AND "
            "h.action = 'root_revoked')",
        ),
    )
    for code, sql in checks:
        for row in await connection.fetch(sql):
            findings.append(IntegrityFinding(code, str(row[0])))
    return findings


async def external_continuity(
    connection: Any, external: Iterable[tuple[str, str, int, str]]
) -> list[IntegrityFinding]:
    """``external``: (tenant, environment, seq, digest) of records in the immutable copy."""
    records = list(external)
    findings: list[IntegrityFinding] = []
    if not records:
        return findings
    rows = await connection.fetch(
        "SELECT seq, digest FROM panasa.trust_audit_outbox WHERE seq = ANY($1::bigint[])",
        [r[2] for r in records],
    )
    in_db = {int(r["seq"]): str(r["digest"]) for r in rows}
    for tenant, environment, seq, digest in records:
        subject = f"{tenant}/{environment}#{seq}"
        if seq not in in_db:
            findings.append(IntegrityFinding("external_record_missing", subject))
        elif in_db[seq] != digest:
            findings.append(IntegrityFinding("external_record_replaced", subject))
    last = await connection.fetchval(
        "SELECT last_value FROM pg_sequences WHERE schemaname = 'panasa' AND sequencename = "
        "split_part(pg_get_serial_sequence('panasa.trust_audit_outbox', 'seq'), '.', 2)"
    )
    if int(last or 0) < max(r[2] for r in records):
        findings.append(IntegrityFinding("identity_reset", "trust_audit_outbox.seq"))
    return findings


class EvidenceIntegrityMonitor:
    """One scheduled pass as the read-only operations login."""

    def __init__(self, settings: DatabaseSettings) -> None:
        self._settings = settings

    async def baseline(self) -> EvidenceFingerprint:
        connection = await connect(self._settings, application_name="panasa-evidence-integrity")
        try:
            fingerprint, _ = await capture(connection)
        finally:
            await connection.close()
        return fingerprint

    async def check(
        self,
        baseline: EvidenceFingerprint,
        external: Iterable[tuple[str, str, int, str]] = (),
    ) -> IntegrityReport:
        connection = await connect(self._settings, application_name="panasa-evidence-integrity")
        try:
            current, live = await capture(connection)
            report = IntegrityReport(current, live + compare(baseline, current))
            report.findings += await consistency(connection)
            report.findings += await external_continuity(connection, external)
        finally:
            await connection.close()
        return report


__all__ = [
    "EVIDENCE_FUNCTIONS",
    "EVIDENCE_TABLES",
    "EVIDENCE_TRIGGERS",
    "EvidenceFingerprint",
    "EvidenceIntegrityMonitor",
    "IntegrityFinding",
    "IntegrityReport",
    "capture",
    "compare",
    "consistency",
    "external_continuity",
]
