"""Generate PROPOSED_VULNERABILITY_EXCEPTIONS.json from the remediated scans (G2, D16-E).

    python -I make_proposed_exceptions.py <remediated evidence dir> <output json>

Status PROPOSED, UNSIGNED: ``signature`` is null, ``approver`` is "PENDING", ``approved_at`` is
null. Nothing here is an approval. Entries use the gate's schema (one entry per finding and
image, scope = image repository + local image ID) so an approver can review, edit and sign
it; the gate refuses it as-is (``register_not_approved``)."""

import json
import sys
from pathlib import Path

ev, out = Path(sys.argv[1]), Path(sys.argv[2])
IMAGES = {
    "agent-runtime": "panasa/agent-runtime",
    "factory-control-plane": "panasa/factory-control-plane",
    "decision-authority": "panasa/decision-authority",
}
# Shared objects mapped into the runtime and Factory processes
# (base_review/loaded_shared_objects.txt); everything else is present but not loaded.
LOADED = {"libc6", "libssl3t64", "zlib1g", "libbz2-1.0", "liblzma5", "libsqlite3-0", "libuuid1",
          "libzstd1", "libgcc-s1"}
WHY = {
    "libc6": "glibc is loaded by every process; Debian marks this no-DSA/won't-fix. No newer "
    "glibc exists for Debian 13; re-pin when the python:3.12-slim image ships a fix.",
    "libc-bin": "glibc utilities (ldconfig, getconf); the service never executes them. Same "
    "source as libc6.",
    "libsqlite3-0": "SQLite is loaded (stdlib sqlite3; local-mode ledgers). Exploitation needs "
    "attacker-controlled SQL or database files; the services open only their own files.",
    "libuuid1": "Loaded via the stdlib uuid module; the util-linux CVEs concern the util-linux "
    "tools and their parsers, not uuid generation. Debian won't-fix.",
    "libgcc-s1": "GCC runtime (unwinder) loaded by CPython; Debian won't-fix for the gcc-14 "
    "advisories.",
    "gcc-14-base": "Metadata package only (no executable code loaded).",
    "libstdc++6": "Present in the base image; not loaded by the service processes.",
    "zlib1g": "BLOCKED by the gate (fix available) - not exceptable; listed for completeness.",
    "perl-base": "Debian essential package present in the base image; never executed by the "
    "services (no shell or perl in any service code path).",
    "libacl1": "Present (coreutils dependency); not loaded by the service processes.",
}
DEFAULT_WHY = ("Present in the base image (util-linux/ncurses tooling); never executed or "
               "loaded by the service processes; Debian won't-fix.")

ids = {}
for line in (ev / "image_ids.txt").read_text(encoding="utf-8").splitlines():
    name, image_id = line.split()[:2]
    ids[name] = image_id

entries = []
for name, repository in IMAGES.items():
    report = json.loads((ev / f"grype_{name}.json").read_text(encoding="utf-8"))
    seen = set()
    for match in report["matches"]:
        v, a = match["vulnerability"], match["artifact"]
        fix = v.get("fix") or {}
        if v.get("severity") != "High" or fix.get("state") == "fixed" or fix.get("versions"):
            continue
        key = (v["id"], a["name"], a["version"])
        if key in seen:
            continue
        seen.add(key)
        entries.append({
            "vulnerability_id": v["id"],
            "package": a["name"],
            "installed_version": a["version"],
            "scope": {"repository": repository, "digest": ids[name]},
            "reachability": "loaded" if a["name"] in LOADED else "present-not-loaded",
            "justification": f"[PROPOSED] Debian fix state: {fix.get('state') or 'none'}. "
            + WHY.get(a["name"], DEFAULT_WHY),
            "approver": "PENDING",
            "approved_at": None,
            "expires_at": "2027-02-15T00:00:00Z",
        })
entries.sort(key=lambda e: (e["scope"]["repository"], e["vulnerability_id"], e["package"]))
register = {
    "format": "panasa-vulnerability-exceptions/v1",
    "status": "PROPOSED",
    "register_id": "g2-remediated-2026-11-17-PROPOSED-UNSIGNED",
    "entries": entries,
    "signature": None,
}
out.write_text(json.dumps(register, indent=2) + "\n", encoding="utf-8")
print(f"{len(entries)} proposed entries")
