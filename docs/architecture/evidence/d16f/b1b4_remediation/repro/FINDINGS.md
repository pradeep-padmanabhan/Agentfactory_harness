# Runtime image reproducibility — root cause and correction proposal (AR-20261203-RELEASE-SECURITY-02 item 5)

Status: **investigation complete; correction PROPOSED, not applied.** No Dockerfile or lock file was
changed. All experiments ran in the pinned base image (`python@sha256:191083cd…`, linux/amd64
`4a68d316…`) with `--network none`, against the two venv layers extracted from the two earlier
runtime builds (build 1 blob `a8b1d0a5…`, build 2 blob `d3dbbe6c…`). Script: `E:\panasa-b1b4\repro\exp.sh`.

## Observation

Exactly one file differs between the two builds' venv layers:
`site-packages/langchain_core/tracers/__pycache__/log_stream.cpython-312.pyc`
(`41a908dc…` in build 1, `6c8eabf2…` in build 2). Every other file is byte-identical, including all
sources, RECORDs, metadata and permissions.

## Elimination of candidate causes

| Candidate | Test | Result |
|---|---|---|
| Build paths / `co_filename` | unmarshal both; compare `co_filename` | identical (`/opt/venv/…/log_stream.py`) |
| Timestamps / header / invalidation mode | compare 16-byte headers | identical: flags `0x3` (checked-hash), same source hash |
| Different source or compiler semantics | `code_a == code_b` after `marshal.loads` | **equal**: same code objects |
| Hash seed (set/frozenset order) | serial recompile with `PYTHONHASHSEED` = 0, 1 and random | 0 of 1,854 files differ (the Dockerfile already pins 0) |
| File ordering / archive serialisation | layer diff | only the one `.pyc`'s content differs; tar entries and metadata identical |
| **Compile history inside one process** | compile `log_stream.py` alone, then again after other files in the same process (`history` step) | **2 distinct outputs** (`a4dce348…` alone; `7f43e553…` after any preceding work) |

## Root cause

CPython's `marshal` writes `FLAG_REF` back-references for objects whose reference count is greater
than one when they are serialised. Interned strings and shared constants have refcounts that depend
on what the *same process* compiled before. So the bytes of a `.pyc` can depend on which files a
compiler process handled earlier, even though the code object is identical.

`UV_COMPILE_BYTECODE=1` makes uv compile site-packages with a pool of parallel Python worker
processes. Which worker compiles which file, and in what order, is not deterministic between builds.
That produced the build 1 / build 2 difference.

The same mechanism affects `pycparser/__pycache__/c_parser.cpython-312.pyc`. It happened to match
between the two observed builds, but it differs from a serial compile. The residual was already
noted in `runtime/Dockerfile` (comment at line 31) and `g2_container_design.md`; this investigation
identifies the cause.

The difference has no functional or security impact: the code objects are equal. But the final image
digest is not reproducible, so an independent rebuild cannot confirm the signed digest.

## Validation of a deterministic alternative

Serial `python -m compileall -q -j 1 -o 0 --invalidation-mode checked-hash <site-packages>` with
`PYTHONHASHSEED=0`:
- **byte-identical across two independent runs** (1,854 of 1,854 files);
- byte-identical to uv's output for 1,852 of 1,854 files. The only differences are the two
  history-sensitive files above, and for `log_stream` the serial result equals build 2's bytes;
- same header format as uv (checked-hash, flags `0x3`), so import-time validation behaviour does
  not change;
- takes about 5 s for the runtime venv;
- uv adds no `.pyc` entries to any `RECORD`, and every `.pyc` is under `site-packages`. Replacing
  uv's compile step therefore changes nothing in the image except those two files' bytes.

`compileall` visits directory entries in sorted order, and one process with fixed input gives fixed
history. That is why the serial run is deterministic. `-j N` was also stable across two runs
locally, but it relies on worker scheduling and is **not** proposed.

## Proposed minimal correction (requires approval; touches production Dockerfiles)

In the builder stage of `runtime/Dockerfile`, and identically in `control-plane/Dockerfile` and
`decision-authority/Dockerfile`, which use the same pattern:

```dockerfile
    UV_COMPILE_BYTECODE=0 \
...
# (was UV_COMPILE_BYTECODE=1: uv's parallel compile is history-dependent; compiled below instead)
RUN uv sync --frozen --no-dev --no-editable --all-extras \
    && find /opt/venv -name uv_cache.json -delete \
    && sed -i '\#/uv_cache\.json,#d' /opt/venv/lib/python3.12/site-packages/*.dist-info/RECORD \
    # One process, sorted order, checked-hash pycs (same format uv wrote): byte-reproducible.
    && /opt/venv/bin/python -m compileall -q -j 1 -o 0 --invalidation-mode checked-hash \
         /opt/venv/lib/python3.12/site-packages \
    && /opt/venv/bin/python -c "import panasa_runtime_api, agent_harness, panasa_langgraph_adapter, panasa_providers_postgres"
```

Not removed: bytecode is still precompiled (start-up time and a read-only filesystem are unaffected);
no application functionality changes; the lock, `--frozen` and hash checking are unchanged.

## Validation plan (after approval)

1. Build each service image twice from the same commit, with `--no-cache`, the same
   `SOURCE_DATE_EPOCH`, on clean builders. Require identical OCI manifest digests.
2. Diff the venv layers file-by-file. Require 0 differences.
3. Run the image smoke test, the complete gate and the complete emulator suite against the rebuilt
   images.
4. Rerun the container scans (Trivy, grype) and the SBOM. Expect the same package set, since the
   compile step does not change packages.
5. **Artifact identity:** the scan, the SBOM, the signature and the provenance are all generated
   against the digest of the build that is published. The second build is only a reproducibility
   witness, compared by digest; it is never the thing signed. The signing rehearsal must assert that
   the signed subject digest equals the pushed manifest digest. That assertion already exists in the
   B4 plan.
