"""TEST SUPPORT (D16-C, F-4 review, 2026-11-09): a COMPLETE privilege inventory of one database.

Two views, both read through the catalog only (superuser connection, READ ONLY):

* ``effective``: what each named PRINCIPAL (a real login role) can actually do, including
  every privilege inherited through role membership, as PostgreSQL decides it
  (``has_*_privilege``): database (CONNECT, CREATE, TEMPORARY); schemas ``panasa``,
  ``public``, ``extensions`` (USAGE, CREATE); every table, view and materialised view (SELECT,
  INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER); every column where the column
  privilege holds although the table privilege does not (column-only grants); every sequence
  (USAGE, SELECT, UPDATE); every function in ``panasa`` (EXECUTE, marked when SECURITY
  DEFINER); and the transitive role memberships.
* ``direct``: every ACL entry (PostgreSQL's default ACL when none is stored, so an ACL equal
  to the default and a NULL one read the same) granted in this database to the platform
  GROUP roles (and PUBLIC) on the database, schemas, relations, columns, sequences and
  functions, plus every row-level-security policy and the roles it applies to.

Row-level security is a further restriction on top of these privileges and is listed, not
evaluated, here."""

from typing import Any, Final

GROUPS: Final = (
    "panasa_factory",
    "panasa_runtime",
    "panasa_decider",
    "panasa_record_relay",
    "panasa_secadmin",
    "panasa_migrator",
    "panasa_ops",
    "panasa_provisioner",
)
TABLE_PRIVILEGES: Final = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)


async def _effective(conn: Any, role: str) -> list[str]:
    found: list[str] = []
    for priv in ("CONNECT", "CREATE", "TEMPORARY"):
        if await conn.fetchval(
            "SELECT has_database_privilege($1, current_database(), $2)", role, priv
        ):
            found.append(f"database:{priv}")
    for schema in ("panasa", "public", "extensions"):
        for priv in ("USAGE", "CREATE"):
            if await conn.fetchval(
                "SELECT to_regnamespace($2) IS NOT NULL AND has_schema_privilege($1, $2, $3)",
                role,
                schema,
                priv,
            ):
                found.append(f"schema:{schema}:{priv}")
    rows = await conn.fetch(
        """
        SELECT 'table:' || c.relname || ':' || p AS entry
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace,
             unnest($2::text[]) p
        WHERE n.nspname = 'panasa' AND c.relkind IN ('r', 'p', 'v', 'm')
          AND has_table_privilege($1, c.oid, p)
        UNION ALL
        SELECT 'column:' || c.relname || '.' || a.attname || ':' || p
        FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace,
             unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) p
        WHERE n.nspname = 'panasa' AND c.relkind IN ('r', 'p', 'v', 'm')
          AND a.attnum > 0 AND NOT a.attisdropped
          AND has_column_privilege($1, c.oid, a.attnum, p)
          AND NOT has_table_privilege($1, c.oid, p)
        UNION ALL
        SELECT 'sequence:' || c.relname || ':' || p
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace,
             unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']) p
        WHERE n.nspname = 'panasa' AND c.relkind = 'S'
          AND has_sequence_privilege($1, c.oid, p)
        UNION ALL
        SELECT 'function:' || p.proname || '(' || pg_get_function_identity_arguments(p.oid)
               || ')' || CASE WHEN p.prosecdef THEN ':EXECUTE DEFINER' ELSE ':EXECUTE' END
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'panasa' AND has_function_privilege($1, p.oid, 'EXECUTE')
        """,
        role,
        list(TABLE_PRIVILEGES),
    )
    found.extend(str(r["entry"]) for r in rows)
    members = await conn.fetch(
        """
        WITH RECURSIVE m(roleid) AS (
            SELECT a.roleid FROM pg_auth_members a WHERE a.member = $1::regrole
            UNION SELECT a.roleid FROM pg_auth_members a JOIN m ON a.member = m.roleid
        )
        SELECT 'member_of:' || r.rolname AS entry FROM m JOIN pg_roles r ON r.oid = m.roleid
        """,
        role,
    )
    found.extend(str(r["entry"]) for r in members)
    return sorted(found)


async def _direct(conn: Any) -> list[str]:
    rows = await conn.fetch(
        """
        WITH grantees AS (SELECT oid, rolname FROM pg_roles WHERE rolname = ANY($1::text[])
                          UNION ALL SELECT 0::oid, 'PUBLIC')
        SELECT 'database:' || g.rolname || ':' || a.privilege_type AS entry
        FROM pg_database d,
             aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
             JOIN grantees g ON g.oid = a.grantee
        WHERE d.datname = current_database()
        UNION ALL
        SELECT 'schema:' || s.nspname || ':' || g.rolname || ':' || a.privilege_type
        FROM pg_namespace s,
             aclexplode(coalesce(s.nspacl, acldefault('n', s.nspowner))) a
             JOIN grantees g ON g.oid = a.grantee
        WHERE s.nspname IN ('panasa', 'public', 'extensions')
        UNION ALL
        SELECT CASE c.relkind WHEN 'S' THEN 'sequence:' ELSE 'table:' END || c.relname || ':'
               || g.rolname || ':' || a.privilege_type
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace,
             aclexplode(coalesce(
                 c.relacl,
                 acldefault(CASE c.relkind WHEN 'S' THEN 's' ELSE 'r' END::"char", c.relowner)
             )) a
             JOIN grantees g ON g.oid = a.grantee
        WHERE n.nspname = 'panasa'
        UNION ALL
        SELECT 'column:' || c.relname || '.' || t.attname || ':' || g.rolname || ':'
               || a.privilege_type
        FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(t.attacl) a
             JOIN grantees g ON g.oid = a.grantee
        WHERE n.nspname = 'panasa'
        UNION ALL
        SELECT 'function:' || p.proname || '(' || pg_get_function_identity_arguments(p.oid)
               || '):' || g.rolname || ':' || a.privilege_type
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace,
             aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
             JOIN grantees g ON g.oid = a.grantee
        WHERE n.nspname = 'panasa'
        UNION ALL
        SELECT 'policy:' || tablename || ':' || policyname || ':' || cmd || ':'
               || array_to_string(roles, ',')
        FROM pg_policies WHERE schemaname = 'panasa'
        """,
        list(GROUPS),
    )
    return sorted(str(r["entry"]) for r in rows)


async def inventory(conn: Any, principals: dict[str, str]) -> dict[str, Any]:
    """``principals``: label -> login role name. One READ ONLY transaction."""
    async with conn.transaction(readonly=True):
        return {
            "effective": {
                label: await _effective(conn, role) for label, role in principals.items()
            },
            "direct": await _direct(conn),
        }


async def functions(conn: Any) -> set[str]:
    """Every function in ``panasa`` as ``name(arguments)``: to tell a DROPPED object from a
    revoked privilege."""
    rows = await conn.fetch(
        "SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' AS f "
        "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'panasa'"
    )
    return {str(r["f"]) for r in rows}


def diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {"effective": {}, "direct": {}}
    for label in before["effective"]:
        old, new = set(before["effective"][label]), set(after["effective"][label])
        result["effective"][label] = {"removed": sorted(old - new), "added": sorted(new - old)}
    old, new = set(before["direct"]), set(after["direct"])
    result["direct"] = {"removed": sorted(old - new), "added": sorted(new - old)}
    return result
