"""D16F B7-C: rehearse ``rotate_local_secrets.py`` against a DISPOSABLE cluster. LOCAL ONLY.

    cd packages/providers-postgres
    .venv/Scripts/python.exe ../../deploy/local/rotation_rehearsal/rehearse.py \
        <new empty work dir> <evidence dir>

Starts ``compose.yaml`` (its own project, port 55632 and volume, SYNTHETIC secrets), seeds
synthetic tenant logins of every workload kind (including ``exporter``), a database with
data, one unrelated login and held sessions. Then it runs, through the real script:

- a dry run;
- an injected failure INSIDE the transaction;
- interruptions after staging, after the commit, in the middle of the file rewrite and after
  the file rewrite, each followed by ``--recover``;
- a full rotation with a container restart.

After every step it checks the expected outcome:
- which credential set authenticates;
- held sessions ended or kept;
- the unrelated login untouched;
- the data and the catalog unchanged;
- no old, new, staged or derived secret in any output.

The cluster is removed at the end. Nothing here touches ``panasa-local-postgres-1``.
"""

import asyncio
import importlib.util
import json
import os
import secrets
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PACKAGE = Path.cwd()
REPO = PACKAGE.parents[1]
HERE = Path(__file__).resolve().parent
COMPOSE = HERE / "compose.yaml"
PROJECT = "panasa-rotation-rehearsal"
CONTAINER = f"{PROJECT}-postgres-1"
PORT = 55632
DEVACT_DB = "rehearsal_devact"
TENANTS = ("rehearsal-tenant-1", "rehearsal-tenant-2", "rehearsal-tenant-3")
WORKLOADS = ("factory", "runtime", "decider", "relay", "exporter")
NAMES = ("pg_bootstrap", "pg_migrator", "pg_provisioner", "pg_ops", "pg_secadmin")

spec = importlib.util.spec_from_file_location("rotation", REPO / "deploy/local/rotate_local_secrets.py")
assert spec is not None and spec.loader is not None
rotation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rotation)


def compose(work: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PANASA_REHEARSAL_SECRETS": str(work / "secrets"),
           "PANASA_REHEARSAL_PG_PORT": str(PORT)}  # fmt: skip
    return subprocess.run(  # noqa: S603 - fixed argv
        ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), *args],
        env=env, capture_output=True, text=True, timeout=600,
    )  # fmt: skip


def target(work: Path, evidence: Path) -> Any:
    return rotation.Target(
        container=CONTAINER, port=PORT, secrets=work / "secrets", evidence=evidence,
        devact_database=DEVACT_DB, restart=False, fail_at=None,
    )  # fmt: skip


def all_known_values(work: Path) -> set[str]:
    """Every secret this rehearsal ever held: current files, staged files, derived tenants."""
    values: set[str] = set()
    for folder in (work / "secrets", work / "secrets" / rotation.PENDING):
        for name in NAMES:
            path = folder / name
            if path.is_file():
                values.add(path.read_text(encoding="ascii").strip())
    seeds = list(values)
    roles = [rotation.role_for(t, w) for t in (*TENANTS, *rotation.DEVACT_TENANTS) for w in WORKLOADS]
    values |= {rotation.derived(seed, role) for seed in seeds for role in roles}
    return values


class Run:
    def __init__(self, work: Path, evidence: Path) -> None:
        self.work, self.evidence = work, evidence
        self.ever: set[str] = set()
        self.outputs: list[str] = []
        self.steps: list[dict[str, Any]] = []

    def remember(self) -> None:
        self.ever |= all_known_values(self.work)

    def script(self, name: str, *args: str) -> tuple[int, dict[str, Any]]:
        self.remember()
        evidence = self.evidence / f"{name}.json"
        done = subprocess.run(  # noqa: S603 - fixed argv, the script under test
            [sys.executable, str(REPO / "deploy/local/rotate_local_secrets.py"),
             "--container", CONTAINER, "--port", str(PORT),
             "--secrets-dir", str(self.work / "secrets"), "--devact-database", DEVACT_DB,
             "--evidence", str(evidence), *args],
            cwd=PACKAGE, capture_output=True, text=True, timeout=900,
        )  # fmt: skip
        self.remember()
        self.outputs += [done.stdout, done.stderr, evidence.read_text(encoding="utf-8")]
        (self.evidence / f"{name}.console.txt").write_text(
            done.stdout + "\n--- stderr ---\n" + done.stderr, encoding="utf-8"
        )
        return done.returncode, json.loads(evidence.read_text(encoding="utf-8"))

    def leaked(self) -> int:
        return sum(1 for value in self.ever for text in self.outputs if value in text)


async def seed(t: Any) -> None:
    files = rotation.read_files(t)
    seed = files["pg_provisioner"]
    roles = [rotation.role_for(x, w) for x in (*TENANTS, *rotation.DEVACT_TENANTS) for w in WORKLOADS]
    sql = [f"CREATE ROLE {r} LOGIN PASSWORD '{rotation.scram_verifier(rotation.derived(seed, r))}';"
           for r in roles]  # fmt: skip
    sql += ["CREATE ROLE rehearsal_other LOGIN PASSWORD "
            f"'{rotation.scram_verifier(secrets.token_urlsafe(32))}';"]  # fmt: skip
    rotation.peer_psql(t, "BEGIN;\n" + "\n".join(sql) + "\nCOMMIT;\n")
    rotation.peer_psql(t, f"CREATE DATABASE {DEVACT_DB};")
    grants = [f"GRANT CONNECT ON DATABASE {DEVACT_DB} TO {r};" for r in roles]
    rotation.peer_psql(t, "\n".join(grants))
    rotation.peer_psql(
        t,
        "CREATE TABLE evidence(id int PRIMARY KEY, body text); "
        "INSERT INTO evidence SELECT g, md5(g::text) FROM generate_series(1, 500) g; "
        "ALTER TABLE evidence ENABLE ROW LEVEL SECURITY; "
        "CREATE POLICY own ON evidence USING (true);",
        DEVACT_DB,
    )


def data_digest(t: Any) -> str:
    return rotation.peer_psql(
        t, "SELECT md5(string_agg(id || ':' || body, ',' ORDER BY id)) FROM evidence", DEVACT_DB
    ).strip()


async def hold(t: Any) -> list[Any]:
    """Sessions a service would hold: an administrative and a tenant login."""
    files = rotation.read_files(t)
    tenant = rotation.role_for(TENANTS[0], "runtime")
    return [
        await rotation.connect(rotation.settings(t, "panasa_ops", files["pg_ops"]),
                               application_name="held-ops"),  # fmt: skip
        await rotation.connect(
            rotation.settings(t, tenant, rotation.derived(files["pg_provisioner"], tenant), DEVACT_DB),
            application_name="held-tenant",
        ),
    ]


async def alive(connections: list[Any]) -> list[bool]:
    states = []
    for conn in connections:
        try:
            await conn.fetchval("SELECT 1")
            states.append(True)
        except Exception:  # noqa: BLE001 - terminated by the server
            states.append(False)
    return states


async def close(connections: list[Any]) -> None:
    for conn in connections:
        try:
            await conn.close(timeout=5)
        except Exception:  # noqa: BLE001,S110 - already ended
            pass


async def current_set_authenticates(t: Any) -> bool:
    files = rotation.read_files(t)
    return all([await rotation.authenticates(t, rotation.ADMIN[n], files[n]) for n in NAMES])


async def other_untouched(t: Any, before: dict[str, str]) -> bool:
    return rotation.verifier_digests(t).get("rehearsal_other") == before.get("rehearsal_other")


async def scenario(
    run: Run, t: Any, name: str, fail_at: str | None, expect_committed: bool | None
) -> dict[str, Any]:  # fmt: skip
    held = await hold(t)
    files_before = rotation.read_files(t)
    data_before, catalog_before = data_digest(t), rotation.catalog_snapshot(t)
    verifiers_before = rotation.verifier_digests(t)
    step: dict[str, Any] = {"scenario": name, "fail_at": fail_at}
    if fail_at is None:  # the full rotation, with a restart
        code, ev = run.script(name, "--execute")
        step["execute_exit"], step["execute_result"] = code, ev["result"]
        step["ok"] = code == 0 and ev["result"] == "PASS"
    else:
        code, ev = run.script(name, "--execute", "--no-restart", "--fail-at", fail_at)
        step["execute_exit"], step["execute_result"] = code, ev["result"]
        step["staged_after_interruption"] = rotation.pending_dir(t).exists()
        step["held_sessions_alive_after_interruption"] = await alive(held)
        rcode, rev = run.script(f"{name}_recover", "--recover", "--no-restart")
        step["recover_exit"], step["recover_outcome"] = rcode, rev.get("recovery")
        committed = "had committed" in (rev.get("recovery") or "")
        step["committed"] = committed
        step["ok"] = rcode == 0 and committed is expect_committed
    step["staging_left"] = rotation.pending_dir(t).exists()
    step["current_files_authenticate"] = await current_set_authenticates(t)
    changed = rotation.read_files(t) != files_before
    step["credentials_changed"] = changed
    if changed:
        step["old_admin_refused"] = not any(
            [await rotation.authenticates(t, rotation.ADMIN[n], files_before[n]) for n in NAMES]
        )
        step["held_sessions_ended"] = not any(await alive(held))
    else:
        step["held_sessions_kept"] = all(await alive(held))
    step["data_unchanged"] = data_digest(t) == data_before
    step["catalog_unchanged"] = rotation.catalog_snapshot(t) == catalog_before
    step["unrelated_login_untouched"] = await other_untouched(t, verifiers_before)
    await close(held)
    expect_change = fail_at is None or bool(expect_committed)
    step["ok"] = bool(
        step["ok"]
        and not step["staging_left"]
        and step["current_files_authenticate"]
        and changed is expect_change
        and step.get("old_admin_refused", True)
        and step.get("held_sessions_ended", True)
        and step.get("held_sessions_kept", True)
        and step["data_unchanged"]
        and step["catalog_unchanged"]
        and step["unrelated_login_untouched"]
    )
    run.steps.append(step)
    print(f"{name}: {'PASS' if step['ok'] else 'FAIL'}", file=sys.stderr, flush=True)
    return step


async def rehearse(work: Path, evidence: Path) -> int:
    run = Run(work, evidence)
    t = target(work, evidence / "unused.json")
    up = compose(work, "up", "-d", "--wait")
    if up.returncode != 0:
        raise RuntimeError("compose up failed: " + rotation.scrub_text(up.stderr[-400:]))
    started = datetime.now(UTC).isoformat()
    try:
        await seed(t)
        code, dry = run.script("s0_dry_run")
        inventory = dry.get("scope", {})
        run.steps.append({"scenario": "s0_dry_run", "ok": code == 0 and dry["result"] == "PASS",
                          "tenant_logins": inventory.get("tenant_logins"),
                          "by_workload": inventory.get("tenant_logins_by_workload"),
                          "other_logins": inventory.get("other_logins_not_rotated")})  # fmt: skip
        await scenario(run, t, "s1_failure_inside_transaction", "in_transaction", False)
        await scenario(run, t, "s2_interrupted_after_staging", "after_pending", False)
        await scenario(run, t, "s3_interrupted_after_commit", "after_commit", True)
        await scenario(run, t, "s4_interrupted_mid_file_rewrite", "mid_files", True)
        await scenario(run, t, "s5_interrupted_after_file_rewrite", "after_files", True)
        await scenario(run, t, "s6_full_rotation_with_restart", None, None)
    finally:
        down = compose(work, "down", "-v")
    leaks = run.leaked()
    summary = {
        "started_at": started,
        "finished_at": datetime.now(UTC).isoformat(),
        "cluster": CONTAINER,
        "image": "pgvector/pgvector:0.8.7-pg17-trixie (pinned digest, as the local environment)",
        "secrets": "synthetic, generated for this rehearsal only",
        "steps": run.steps,
        "distinct_secret_values_checked": len(run.ever),
        "outputs_checked": len(run.outputs),
        "secret_occurrences_in_outputs": leaks,
        "cluster_removed": down.returncode == 0,
    }
    summary["result"] = "PASS" if all(s["ok"] for s in run.steps) and leaks == 0 else "FAIL"
    (evidence / "rehearsal_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["result"] == "PASS" else 1


def main() -> int:
    work, evidence = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    if work.exists() and any(work.iterdir()):
        print("work dir must be new or empty", file=sys.stderr)
        return 2
    (work / "secrets").mkdir(parents=True)
    for name in NAMES:
        path = work / "secrets" / name
        path.write_text(secrets.token_urlsafe(32), encoding="ascii")
        os.chmod(path, 0o600)
    evidence.mkdir(parents=True, exist_ok=True)
    return asyncio.run(rehearse(work, evidence))


if __name__ == "__main__":
    sys.exit(main())
