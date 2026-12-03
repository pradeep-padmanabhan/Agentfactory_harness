# Phase 3 release builds — record (2026-12-03)

Source: clean clone of 1b873344cbc802d62b540b0303a5b98e242b0d79, code tree digest 30f9b3ff67ab11a704291a4384d9c9997762a541aea0dbf34517f5882a1640f0, 0 dirty files.
Command: OCI_DIR=<dir> deploy/containers/build.sh rel-1b87334 (build 1) and rel-1b87334-b2 (build 2, after docker buildx prune -af and docker builder prune -af).

| OCI archive | build 1 SHA-256 | build 2 SHA-256 | identical |
|---|---|---|---|
| runtime | `e232acb07dde57f67439c4167000c4640f353ca8775e59e3f1927d407e073a3d` | `b8afac400ebb7c8a4e0c052d848f3e0921ec6d87fb815f5a6a9ec2a8d1ff0817` | NO |
| control-plane | `41d6508ccb638d778ff9d0e424139a448294616e587fc9ca1c2c55114f027a77` | `41d6508ccb638d778ff9d0e424139a448294616e587fc9ca1c2c55114f027a77` | yes |
| decision-authority | `c7cb9c76c54a881eb44e270af5a3089e14b2964545cf28b8bdb4064e1a0c294b` | `c7cb9c76c54a881eb44e270af5a3089e14b2964545cf28b8bdb4064e1a0c294b` | yes |

Image config digests scanned (build 1, grype source.imageID):
- runtime: `sha256:04c21340339e927919e3aeeb9097ec28b7ffc703229125ee697e0398c5e03a96`
- control-plane: `sha256:e53e7a811abd4e7f6803a787564eaef14d45b9e05e863ef200ce54a22cbf6be2`
- decision-authority: `sha256:a6151c42b6bf3a238e9f7a8720c49a1806b365ee17ac34db2bd47d95e76de53f`

All three images carry `org.opencontainers.image.revision=1b873344cbc802d62b540b0303a5b98e242b0d79`
(no `-dirty`) and base label `191083cd…` (base not refreshed: D-1 stop condition, see phase 2).

## Reproducibility result: runtime NOT byte-identical (known residual, now recurring)

The two runtime manifests differ (`06ffaea6…` vs `4e90dc23…`) only through layer 6 of 10
(`COPY /opt/venv /opt/venv`, 48,546,123 vs 48,546,129 bytes compressed). Inside that layer, 7,861
files each; exactly **one** file differs:

`opt/venv/lib/python3.12/site-packages/langchain_core/tracers/__pycache__/log_stream.cpython-312.pyc`
(26,544 vs 26,559 bytes; same mode, owner and rewritten mtime).

Analysis (Python 3.12.13, `marshal.loads` of both files): the 16-byte .pyc headers are equal, and
every code object (bytecode, names, variable names, non-code constants, recursively) is equal. Only
the marshal serialisation differs (`marshal.dumps` of the two loaded objects still differs), i.e.
CPython's reference-flag (`FLAG_REF`) emission, which depends on object reference counts at
compile time. This is the residual already recorded in
`d16e/g2_containers/g2_container_design.md` §5 (one differing `langchain_core` .pyc, there
`prompts/string.cpython-312.pyc`) and in the Dockerfile comment beside `PYTHONHASHSEED=0`. On
2026-11-27 the three images happened to be byte-identical; this run did not reproduce that for
the runtime.

Effect: no functional or security difference (identical code objects). But R-N1b's acceptance
criterion "two builds byte-identical" is **not met for the runtime image** in this run.
control-plane and decision-authority are byte-identical. No source change was made (any fix, e.g.
not shipping compiled bytecode or a deterministic recompile step, changes the Dockerfiles and needs
approval). Cache use: the build 2 log shows 38 `CACHED` steps after pruning. Each service is
built twice within one `build.sh` run (`docker build` to the local store, then `docker buildx build`
for the OCI archive); the second invocation reuses the first one's steps. Within each build the
runtime `RUN uv sync` step executed from scratch exactly once (build 1 and build 2 logs both show it
running, `Using CPython 3.12.16 interpreter …`), and the OCI export reused that same build's result.
So the two OCI venv layers come from two independent `uv sync` executions, which is where the .pyc
was produced and diverged.
