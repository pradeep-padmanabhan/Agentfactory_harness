# Remaining HIGH findings - review input (D16F F7 W6)

> **REVIEW INPUT ONLY. NOTHING IN THIS DOCUMENT IS APPROVED.**
> No row is a vulnerability exception, an acceptance or a waiver. Any exception requires a
> signed, time-limited (at most 90 days), CVE- and image-digest-specific approval by the
> approver, recorded in `deploy/containers/vulnerability-exceptions.json` and signed by a key
> pinned in `deploy/containers/vulnerability-exception-trust.json` (see the gate in
> `.github/workflows/d16e-verify.yml`). This document was not written by, and cannot stand
> in for, the approver.

## Input

- Image: `panasa/agent-runtime:f6-local` (exported tarball `/in/agent-runtime-f6.tar`)
- Report: `docs/architecture/evidence/d16f/f6_container/grype_agent-runtime.json`
- Scanner: grype 0.120.1; DB status in `f6_container/grype_db_status.txt` (schema v6.1.10,
  built 2026-11-16, offline). A newer DB may add or close findings (N-3).
- Totals: CRITICAL=0, HIGH=61 (rows = package x CVE matches); distinct CVEs: 19;
  HIGH with a published fix: 2; python package findings: 0.
- All findings are Debian 13 (trixie) OS packages from the digest-pinned base image
  (`python:3.12-slim@sha256:5e2b...`), recorded in `/var/lib/dpkg/status`.

## Gate consequence (unchanged, not a decision)

Under the existing fail-closed gate, the HIGH rows **with a fix** fail the build outright and
cannot be excepted; the remedy is the base-image refresh (N-1). The no-fix HIGH rows fail
unless the approver signs an exception. Reachability notes below are reviewer prompts, not
conclusions.

## Findings

| # | Severity | Package | Installed | Fixed version | CVE | Base-image refresh fixes it? |
|---|---|---|---|---|---|---|
| 1 | High | `zlib1g` | `1:1.3.dfsg+really1.3.1-1+b1` | 1:1.3.dfsg+really1.3.1-1+deb13u1 | CVE-2026-76844 | Likely yes: Debian has published the fix; a refreshed `python:3.12-slim` digest should carry it (confirm by rescanning after N-1) |
| 2 | High | `zlib1g` | `1:1.3.dfsg+really1.3.1-1+b1` | 1:1.3.dfsg+really1.3.1-1+deb13u1 | CVE-2026-85091 | Likely yes: Debian has published the fix; a refreshed `python:3.12-slim` digest should carry it (confirm by rescanning after N-1) |
| 3 | High | `libncursesw6` | `6.5+20250216-2` | no fix (Debian state: `wont-fix`) | CVE-2025-69720 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 4 | High | `libtinfo6` | `6.5+20250216-2` | no fix (Debian state: `wont-fix`) | CVE-2025-69720 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 5 | High | `ncurses-base` | `6.5+20250216-2` | no fix (Debian state: `wont-fix`) | CVE-2025-69720 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 6 | High | `ncurses-bin` | `6.5+20250216-2` | no fix (Debian state: `wont-fix`) | CVE-2025-69720 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 7 | High | `gcc-14-base` | `14.2.0-19` | no fix (Debian state: `wont-fix`) | CVE-2026-102010 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 8 | High | `libgcc-s1` | `14.2.0-19` | no fix (Debian state: `wont-fix`) | CVE-2026-102010 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 9 | High | `libstdc++6` | `14.2.0-19` | no fix (Debian state: `wont-fix`) | CVE-2026-102010 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 10 | High | `libsqlite3-0` | `3.46.1-7+deb13u2` | no fix (Debian state: `wont-fix`) | CVE-2026-119373 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 11 | High | `libsqlite3-0` | `3.46.1-7+deb13u2` | no fix (Debian state: `wont-fix`) | CVE-2026-119374 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 12 | High | `libsqlite3-0` | `3.46.1-7+deb13u2` | no fix (Debian state: `wont-fix`) | CVE-2026-119379 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 13 | High | `libc-bin` | `2.41-12+deb13u4` | no fix (Debian state: `wont-fix`) | CVE-2026-19499 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 14 | High | `libc6` | `2.41-12+deb13u4` | no fix (Debian state: `wont-fix`) | CVE-2026-19499 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 15 | High | `libc-bin` | `2.41-12+deb13u4` | no fix (Debian state: `wont-fix`) | CVE-2026-5435 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 16 | High | `libc6` | `2.41-12+deb13u4` | no fix (Debian state: `wont-fix`) | CVE-2026-5435 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 17 | High | `libacl1` | `2.3.2-2+b1` | no fix (Debian state: `wont-fix`) | CVE-2026-54369 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 18 | High | `libacl1` | `2.3.2-2+b1` | no fix (Debian state: `wont-fix`) | CVE-2026-54370 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 19 | High | `bsdutils` | `1:2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 20 | High | `libblkid1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 21 | High | `liblastlog2-2` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 22 | High | `libmount1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 23 | High | `libsmartcols1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 24 | High | `libuuid1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 25 | High | `login` | `1:4.16.0-2+really2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 26 | High | `mount` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 27 | High | `util-linux` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-76642 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 28 | High | `bsdutils` | `1:2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 29 | High | `libblkid1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 30 | High | `liblastlog2-2` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 31 | High | `libmount1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 32 | High | `libsmartcols1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 33 | High | `libuuid1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 34 | High | `login` | `1:4.16.0-2+really2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 35 | High | `mount` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 36 | High | `util-linux` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78408 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 37 | High | `bsdutils` | `1:2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 38 | High | `libblkid1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 39 | High | `liblastlog2-2` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 40 | High | `libmount1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 41 | High | `libsmartcols1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 42 | High | `libuuid1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 43 | High | `login` | `1:4.16.0-2+really2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 44 | High | `mount` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 45 | High | `util-linux` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78409 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 46 | High | `bsdutils` | `1:2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 47 | High | `libblkid1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 48 | High | `liblastlog2-2` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 49 | High | `libmount1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 50 | High | `libsmartcols1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 51 | High | `libuuid1` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 52 | High | `login` | `1:4.16.0-2+really2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 53 | High | `mount` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 54 | High | `util-linux` | `2.41.5-0+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-78410 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 55 | High | `perl-base` | `5.40.1-6+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-82560 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 56 | High | `libc-bin` | `2.41-12+deb13u4` | no fix (Debian state: `wont-fix`) | CVE-2026-84243 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 57 | High | `libc6` | `2.41-12+deb13u4` | no fix (Debian state: `wont-fix`) | CVE-2026-84243 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 58 | High | `perl-base` | `5.40.1-6+deb13u1` | no fix (Debian state: `wont-fix`) | CVE-2026-9538 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 59 | High | `gcc-14-base` | `14.2.0-19` | no fix (Debian state: `wont-fix`) | CVE-2026-95619 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 60 | High | `libgcc-s1` | `14.2.0-19` | no fix (Debian state: `wont-fix`) | CVE-2026-95619 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |
| 61 | High | `libstdc++6` | `14.2.0-19` | no fix (Debian state: `wont-fix`) | CVE-2026-95619 | No: no fixed package exists as of the scanner DB build; a refresh would not change it |

## Reviewer prompts (reachability, not conclusions)

- `zlib1g` (fix available): used by Python's `zlib` module at runtime; refresh the base
  image (N-1) and rescan rather than consider an exception.
- `util-linux` family (`bsdutils`, `libblkid1`, `libmount1`, `libsmartcols1`, `libuuid1`,
  `liblastlog2-2`, `login`, `mount`): base-image utilities; check whether the runtime process
  (non-root, no shell entrypoint) ever invokes them, and whether they can be removed in a
  slimmer final stage.
- `perl-base`, `ncurses-*`, `libtinfo6`, `libncursesw6`: essential Debian packages not used
  by the Python application path; candidates for a distroless/minimal final stage (an
  architecture decision, not taken here).
- `libc6`/`libc-bin`, `libgcc-s1`/`libstdc++6`/`gcc-14-base`: loaded by the interpreter;
  reachability depends on the specific CVE's affected function.
- `libsqlite3-0`: loaded only if the `sqlite3` module is imported at runtime (local test
  backends); check the production composition.
- `libacl1`: filesystem ACL library pulled by coreutils; check runtime use.

## Distinct CVEs

CVE-2025-69720, CVE-2026-102010, CVE-2026-119373, CVE-2026-119374, CVE-2026-119379, CVE-2026-19499, CVE-2026-5435, CVE-2026-54369, CVE-2026-54370, CVE-2026-76642, CVE-2026-76844, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410, CVE-2026-82560, CVE-2026-84243, CVE-2026-85091, CVE-2026-9538, CVE-2026-95619
