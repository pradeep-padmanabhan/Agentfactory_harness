# osv-scanner image — provenance assessment (AR-20261203-RELEASE-SECURITY-02 item 8)

Image used for every osv-scanner result in this release:
`ghcr.io/google/osv-scanner-action@sha256:3fa25659351c9a5527b30d73b6f3c2ee0bcac106d6220948211d87379d08f243`
(linux/amd64 manifest `46564b2f…`).

## What was verified locally (no network)

| Property | Evidence | Result |
|---|---|---|
| Integrity | pulled and run by digest only | the bytes are exactly those of that digest |
| Claimed source | OCI labels: `org.opencontainers.image.source=https://github.com/google/osv-scanner`, `revision=02f96a40691c2d155fdda799af436e111231e365`, `version=2.7.1`, created 2026-11-09T03:59:41Z, Apache-2.0 | self-declared by the image; **not proof** |
| Embedded binary | `osv-scanner --version` → `2.7.1_GHAction`, osv-scalibr 0.5.3, commit `02f96a40…`, built 2026-11-09T03:39:40Z. `/root/osv-scanner` sha256 `9210d8b182eb8b23a6aeabe16d3c9d3ae007bb238fb1f95ee527b714fac946bb` | consistent with the labels; still self-declared |
| Publisher signature | `cosign verify` (earlier session) → **"no signatures found"** | **no publisher signature** for this image |
| Runtime posture | Alpine base, 12 layers, entrypoint `bash /root/exit_code_redirect.sh`, **runs as root** | acceptable offline (`--network none`, read-only source mount); noted |

## Conclusion

Digest pinning establishes **integrity, not publisher authenticity**. That the image was built by
Google from `google/osv-scanner@02f96a40` (tag v2.7.1) rests only on:
- the `ghcr.io/google` namespace, which is controlled by the `google` GitHub organisation;
- the image's own labels.

No signature, attestation or checksum independently ties this digest to the source release.
**No unsigned-image exception is requested or assumed.** Until the item below is approved and done,
osv-scanner results remain **corroborating evidence**. Trivy `fs` (pinned, see the tools register)
reported the same lock findings independently: 14 → 0 for the evaluation lock in B3. Image findings
come from grype and Trivy, not osv-scanner.

## Proposal: replace the image with a verified release binary (needs approval for downloads)

osv-scanner publishes release binaries on GitHub Releases. Whether a given release carries SLSA
build provenance or a signed checksums file must be confirmed from the v2.7.1 release page itself,
before relying on it. The proposed procedure:

1. Read-only, anonymous: from `github.com/google/osv-scanner/releases/tag/v2.7.1` (destinations
   `github.com`, `objects.githubusercontent.com`), download `osv-scanner_linux_amd64`, the release
   checksums file and the provenance/attestation asset, if published. Record URLs and SHA-256 hashes.
2. Confirm that tag `v2.7.1` resolves to commit `02f96a40…` (`git ls-remote`, as already done for
   the CI action pins).
3. Verify the provenance:
   - `slsa-verifier verify-artifact --source-uri github.com/google/osv-scanner --source-tag v2.7.1`
     if SLSA provenance is published; or
   - `gh attestation verify --owner google` if GitHub artifact attestations exist.

   Either needs a pinned verifier binary (a separate download request with its own hash) plus the
   Sigstore destinations `rekor.sigstore.dev` and `tuf-repo-cdn.sigstore.dev`.
4. If verified: run the binary in a minimal pinned container (`--network none`, non-root) with the
   same offline DB, compare results with the image's results on the 12 locks, and switch the
   evidence of record to the verified binary.
5. If no provenance is published for that release: keep osv-scanner as corroborating only and
   record the limitation in the tools register. No exception is drafted.

A verified binary is preferable to the image: it has provenance tied to the source tag, no root
entrypoint wrapper, and a smaller attack surface.
