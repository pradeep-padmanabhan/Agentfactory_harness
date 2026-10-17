"""Drive the UNCHANGED existing UI against the local Factory API with Playwright (LOCAL_MOCK).

1. start the Factory (loopback :8000) with real runtime supervision, synthetic users;
2. prepare one agent through the Factory API exactly as the wizard would (create,
   validate, deploy to a real runtime process);
3. start the existing UI's Vite dev server (:5173) with ``VITE_API_URL`` from the
   environment (no file in the UI repository is written or changed);
4. run the Playwright walkthrough; screenshots go to the evidence directory;
5. stop every process (including runtimes) and verify the UI repository's git state is
   exactly what it was (HEAD and uncommitted entries).

Usage: python run_ui_e2e.py [local|langgraph] <evidence-dir>
"""

import contextlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
UI = REPO.parent.parent / "Agent  builder factory UI" / "panasa-agent-builder-ui"
FACTORY_PYTHON = REPO / "control-plane" / ".venv" / "Scripts" / "python.exe"
RUNTIME_PYTHON = REPO / "runtime" / ".venv" / "Scripts" / "python.exe"
UI_MODEL = "anthropic.claude-3-5-sonnet-20241022-v2:0"
PASSWORD = "synthetic ui password 123"
KEEP = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "USERPROFILE", "WINDIR", "HOME",
        "LOCALAPPDATA", "APPDATA")


def http(method: str, url: str, body: Any = None, token: str | None = None) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=120) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as error:
        raw = error.read()
        return error.code, (json.loads(raw) if raw else None)


def wait_http(url: str, ok: tuple[int, ...], timeout: float = 120) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError, urllib.error.URLError):
            request = urllib.request.Request(url, method="GET")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(request, timeout=5) as response:
                    if response.status in ok:
                        return
            except urllib.error.HTTPError as error:
                if error.code in ok:
                    return
        time.sleep(0.5)
    raise SystemExit(f"not ready: {url}")


def ui_git_state() -> tuple[str, str]:
    head = subprocess.run(
        ["git", "-C", str(UI), "rev-parse", "--short", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    status = subprocess.run(
        ["git", "-C", str(UI), "status", "--short"], capture_output=True, text=True
    ).stdout
    return head, status


def main() -> int:
    engine = sys.argv[1] if len(sys.argv) > 1 else "local"
    evidence = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else HERE / "test-results"
    evidence.mkdir(parents=True, exist_ok=True)
    before = ui_git_state()
    root = Path(tempfile.mkdtemp(prefix="panasa-ui-e2e-"))
    route = {
        "adapter": "mock", "invoke_id": "mock/deterministic", "input_price_per_mtok_usd": 3.0,
        "output_price_per_mtok_usd": 15.0, "max_output_tokens_cap": 1024,
        "context_window_tokens": 200000, "supports_tool_use": True,
        "supports_system_prompt": True, "supports_count_tokens": True,
    }
    (root / "catalog.json").write_text(
        json.dumps({"catalog_version": "local-mock-1", "routes": [{"model_id": UI_MODEL, **route}]}),
        encoding="utf-8",
    )
    base = {k: v for k, v in os.environ.items() if k.upper() in KEEP}
    env = {
        **base,
        "PYTHONDONTWRITEBYTECODE": "1",
        "RUNTIME_ENVIRONMENT": "development",
        "PANASA_DEPLOYMENT_TARGET": "local",
        "PANASA_FACTORY_DATA_DIR": str(root / "factory"),
        "PANASA_MODEL_CATALOG_FILE": str(root / "catalog.json"),
        "PANASA_RUNTIME_PYTHON": str(RUNTIME_PYTHON),
        "PANASA_RUN_TIMEOUT_SECONDS": "10",
        "PANASA_ENGINE": engine,
        "PANASA_FACTORY_PORT": "8000",
    }
    email = "developer@tenant-ui.test"
    subprocess.run(
        [str(FACTORY_PYTHON), "-m", "panasa_factory_api", "create-user", "--tenant", "tenant-ui",
         "--email", email, "--role", "developer"],
        env={**env, "PANASA_NEW_USER_PASSWORD": PASSWORD}, check=True, capture_output=True,
    )
    procs: list[subprocess.Popen[bytes]] = []
    log = (root / "factory.log").open("ab")
    procs.append(subprocess.Popen([str(FACTORY_PYTHON), "-m", "panasa_factory_api", "serve"],
                                  env=env, stdout=log, stderr=subprocess.STDOUT))
    try:
        wait_http("http://127.0.0.1:8000/api/v1/platform/health", (401,))
        _, login = http("POST", "http://127.0.0.1:8000/api/v1/auth/login",
                        {"email": email, "password": PASSWORD})
        token = login["access_token"]
        body = {
            "name": "UI Walkthrough Agent", "description": "Synthetic", "business_purpose":
            "UI compatibility walkthrough", "agent_type": "standard", "tags": {},
            "configuration": {
                "model_id": UI_MODEL, "model_provider": "bedrock",
                "system_prompt": "You are a synthetic assistant.", "temperature": 0.3,
                "top_p": 0.9, "max_tokens": 1024, "fallback_model_string": None, "kb_id": None,
                "guardrail_policy_id": None,
                "tool_instances": [{"connector_id": "lookup"}, {"connector_id": "wire_transfer"}],
                "output_schema": None,
                "memory": {"memory_type": "none", "persistent_memory_ttl_days": 30,
                           "max_session_turns": 50},
                "rate_limit_rpm": 60, "rate_limit_rpd": None, "monthly_budget_usd": 5.0,
            },
        }
        status, created = http("POST", "http://127.0.0.1:8000/api/v1/agents", body, token)
        assert status == 201, created
        agent = created["agent_id"]
        status, report = http("POST", f"http://127.0.0.1:8000/api/v1/agents/{agent}/generate-iac",
                              None, token)
        assert status == 200, report
        _, deploy = http("POST", f"http://127.0.0.1:8000/api/v1/agents/{agent}/deploy", None, token)
        for _ in range(240):
            _, record = http("GET", f"http://127.0.0.1:8000/api/v1/deployments/{deploy['deployment_id']}",
                             None, token)
            if record["status"] in ("ACTIVE", "FAILED", "BLOCKED"):
                break
            time.sleep(0.5)
        assert record["status"] == "ACTIVE", record
        ui_log = (root / "ui.log").open("ab")
        procs.append(subprocess.Popen(
            ["node", str(UI / "node_modules" / "vite" / "bin" / "vite.js"), "--port", "5173",
             "--strictPort", "--host", "localhost"],
            cwd=str(UI), env={**base, "VITE_API_URL": "http://localhost:8000"},
            stdout=ui_log, stderr=subprocess.STDOUT,
        ))
        wait_http("http://localhost:5173/", (200,))
        result = subprocess.run(
            ["node", str(HERE / "node_modules" / "@playwright" / "test" / "cli.js"), "test",
             "--config", str(HERE / "playwright.config.mjs")],
            cwd=str(HERE),
            env={**base, "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1", "E2E_EMAIL": email,
                 "E2E_PASSWORD": PASSWORD, "E2E_AGENT_ID": agent,
                 "E2E_AGENT_NAME": "UI Walkthrough Agent", "E2E_SCREENSHOTS": str(evidence),
                 "E2E_OUTPUT": str(root / "playwright")},
        )
        code = result.returncode
        if code == 0:  # the approval made in the browser really resumed the paused run
            _, reviews = http("GET", "http://127.0.0.1:8000/api/v1/hitl/reviews", None, token)
            decided = [r for r in reviews["items"] if r["status"] == "approved"]
            _, runs = http("GET", f"http://127.0.0.1:8000/api/v1/agents/{agent}/runs", None, token)
            resumed = [r for r in runs["items"] if r["run_id"] == decided[0]["run_id"]]
            print("approved review:", decided[0]["review_id"], "by", decided[0]["resolved_by"])
            print("paused run after approval:", resumed[0]["status"])
            if resumed[0]["status"] != "SUCCESS":
                code = 3
    finally:
        for proc in procs:
            proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=30)
        with contextlib.suppress(Exception):  # runtimes started by the Factory
            db = sqlite3.connect(root / "factory" / "factory.sqlite")
            for (pid,) in db.execute("SELECT pid FROM runtimes WHERE pid IS NOT NULL"):
                with contextlib.suppress(OSError):
                    os.kill(int(pid), 15)
            db.close()
    after = ui_git_state()
    print("ui repository before:", before[0], len(before[1].splitlines()), "entries")
    print("ui repository after: ", after[0], len(after[1].splitlines()), "entries")
    if after != before:
        print("UI REPOSITORY CHANGED", file=sys.stderr)
        return 2
    with contextlib.suppress(OSError):
        shutil.copy(root / "factory.log", evidence / f"factory-{engine}.log")
    return code


if __name__ == "__main__":
    sys.exit(main())
