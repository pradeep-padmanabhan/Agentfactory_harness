# Verified tool inventory (AR-1124-15, 2026-11-27)

| Tool | Version | Artefact | SHA-256 / digest | Verification |
|---|---|---|---|---|
| cosign | v3.1.6 (commit 252f10a8) | cosign-windows-amd64.exe | 0a5abb35f16b18266d6f3991cb69f8933c4449c1eafb475ae57bde554b273ddf | publisher checksum file; keyless bundle verified (keyless@projectsigstore.iam.gserviceaccount.com, https://accounts.google.com) |
| gitleaks | 8.30.1 | gitleaks_8.30.1_windows_x64.zip | d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e | publisher checksum file |
| trufflehog | 3.100.1 | trufflehog_3.100.1_windows_amd64.tar.gz | c09bf4660d3d38adb270932bb5cd58ee572867b315cf70dccfe3d217654016ea | publisher checksum file; checksum file's keyless signature verified (trufflesecurity/trufflehog GitHub workflow) |
| grype | 0.120.1 (commit 6f8d854a) | anchore/grype image | sha256:2b09e7458fbaf87354998f0c8e3c66a9583ef46bf6a5f5c8b5f4f73d02a756d1 | pinned digest (published manifest list); NOTE: tag v0.120.1 now resolves to sha256:e4a44ef4… (re-pushed) |
| grype DB | schema v6.1.10, built 2026-11-27T06:22:11Z | vulnerability-db_v6.1.10_2026-11-27T00:21:50Z_1795760531.tar.zst | b1f986487adf96493a3f0f2a11c1617ceb00f2a78fa3ee1a7ddbb42c2eb001cf | listing checksum matched; grype db status = valid |
| syft | 1.54.1 | anchore/syft image | sha256:3eb5379ba7b409c3f4069b686110527af0c47df993fa5c10d13e7cf34f49b1aa | digest equals Docker Hub tag v1.54.1 |
| Trivy | 0.76.2 | ghcr.io/aquasecurity/trivy (= Docker Hub aquasec/trivy:0.76.2) | sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb | keyless signature verified (aquasecurity/trivy reusable-release.yaml@refs/tags/v0.76.2) |
| Trivy DB / Java DB | v2 updated 2026-11-27T07:06:44Z / v1 updated 2026-11-27T00:57:29Z | ghcr.io/aquasecurity/trivy-db:2, trivy-java-db:1 | OCI artefacts (Trivy-verified) | explicit --db-repository / --java-db-repository; version check off |
| bandit | 1.9.4 | wheel (isolated tool venv) | see sast_tools_requirements.lock | installed offline with --require-hashes |
| semgrep | 1.136.0 | wheel (isolated tool venv) | see sast_tools_requirements.lock | installed offline with --require-hashes; --metrics=off, version check off |
| semgrep rules p/python | 151 rules | p-python.yaml | de5bc79d074c3b4146338a0bf95830406f169bd91ac590a2f1ef111f162e23f5 | saved once, run from file |
| semgrep rules p/security-audit | 225 rules | p-security-audit.yaml | 6d2f9a77b0372395072aa859ffd47f57b5851e1511da72a6c1b7ff9898ee1313 | saved once, run from file |
