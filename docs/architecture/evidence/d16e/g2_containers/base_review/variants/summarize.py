"""Summarise the G2 base-image review scans (grype JSON) into base_review/summary.txt."""
import collections
import json
import sys
from pathlib import Path

ORDER = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
# Debian packages whose shared objects are actually MAPPED into the runtime and Factory
# processes (base_review/loaded_shared_objects.txt) + the CPython binary itself.
LOADED = {"libc6", "libc-bin", "libssl3t64", "zlib1g", "libbz2-1.0", "liblzma5", "libsqlite3-0",
          "libuuid1", "libzstd1", "libgcc-s1", "python", "openssl-provider-legacy"}
# libc-bin shares source/CVEs with libc6 (ldconfig etc.); openssl-provider-legacy is only
# loaded if the legacy provider is requested (it is not by default) -> flagged separately.
NOT_LOADED_BUT_SAME_SOURCE = {"libc-bin": "libc6 source (binary tools; the library itself is loaded)",
                              "openssl-provider-legacy": "openssl source (provider not loaded by default)"}

ev = Path(sys.argv[1])
names = sys.argv[2:]
lines = []
table = []
for name in names:
    p = ev / f"grype_{name}.json"
    if not p.exists():
        continue
    data = json.loads(p.read_text(encoding="utf-8"))
    rows = {}
    for m in data["matches"]:
        v, a = m["vulnerability"], m["artifact"]
        rows[(v["id"], a["name"], a["version"])] = (
            v.get("severity", "Unknown"), a["type"], v.get("fix", {}).get("state", ""),
            ",".join(v.get("fix", {}).get("versions", [])))
    sev = collections.Counter(r[0] for r in rows.values())
    fixed = collections.Counter(r[0] for r in rows.values() if r[2] == "fixed")
    ch = {k: r for k, r in rows.items() if r[0] in ("Critical", "High")}
    loaded = {k: r for k, r in ch.items() if k[1] in LOADED and k[1] not in NOT_LOADED_BUT_SAME_SOURCE}
    table.append((name, [sev.get(s, 0) for s in ORDER], len(ch), len(loaded),
                  sum(1 for r in ch.values() if r[2] == "fixed")))
    lines.append(f"== {name}")
    lines.append("   " + "  ".join(f"{s}={sev.get(s, 0)}" for s in ORDER)
                 + "   | fix available: " + "  ".join(f"{s}={fixed.get(s, 0)}" for s in ORDER))
    bypkg = collections.defaultdict(lambda: collections.Counter())
    for k, r in ch.items():
        bypkg[(k[1], k[2], r[1])][r[0]] += 1
    for (pkg, ver, typ), c in sorted(bypkg.items(), key=lambda kv: (-kv[1]["Critical"], -kv[1]["High"], kv[0])):
        tag = "LOADED" if pkg in LOADED and pkg not in NOT_LOADED_BUT_SAME_SOURCE else (
            "same-source:" + NOT_LOADED_BUT_SAME_SOURCE[pkg] if pkg in NOT_LOADED_BUT_SAME_SOURCE else "present-only")
        fixes = sorted({r[3] for k, r in ch.items() if k[1] == pkg and r[3]})
        lines.append(f"   C={c['Critical']:<2} H={c['High']:<3} {pkg} {ver} ({typ}) [{tag}] fixed-in: {'; '.join(fixes)[:120]}")
    lines.append("")
hdr = f"{'image':40} {'C':>4} {'H':>4} {'M':>4} {'L':>4} {'N':>4} {'U':>4}  C+H  C+H-in-loaded-pkgs  C+H-fixable"
out = ["G2 base-image review — grype v0.120.1 (pinned digest), offline, DB v6.1.10 built 2026-11-16",
       "Unique (vulnerability, package, version). LOADED = shared object mapped into the runtime/Factory",
       "process (base_review/loaded_shared_objects.txt) or the CPython binary; present-only = in the",
       "image but not loaded by the service process (still usable by an attacker with code execution).",
       "", hdr]
for name, counts, chn, ld, fx in table:
    out.append(f"{name:40} " + " ".join(f"{c:>4}" for c in counts) + f"  {chn:>4}  {ld:>18}  {fx:>11}")
out += ["", *lines]
(ev / "summary.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out[:20]))
