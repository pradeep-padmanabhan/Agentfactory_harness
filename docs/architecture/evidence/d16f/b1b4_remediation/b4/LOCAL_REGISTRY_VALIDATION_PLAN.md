# B4 — Disposable local registry validation plan (AR-20261203-RELEASE-SECURITY-02)

Status: **plan only.** No registry image was downloaded or run. No ECR or external registry is
involved at any step. This closes the gap left by the blob-signing rehearsal (release report §8):
signatures and attestations are not yet exercised through a registry.

## 1. Download request (requires approval)

| Item | Exact reference | Destinations | Verification |
|---|---|---|---|
| Registry | `docker.io/library/registry:3` (CNCF `distribution/distribution`, Docker Official Image), resolved to its index digest at request time; linux/amd64 only | `registry-1.docker.io`, `auth.docker.io`, Docker Hub blob CDN | index digest recorded; BuildKit provenance attestation read from the index; source commit cross-checked against `docker-library/official-images` `library/registry` |

No other download is needed:
- **cosign:** the pinned `cosign-windows-amd64.exe` already used for the rehearsal.
- **Image publishing:** Docker's containerd image store; see step 3.
- **Fallback, only if step 3 fails:** `crane` or `oras`. That would be a separate request with its
  own hash and provenance.

## 2. Isolation and exposure

```
docker run -d --rm --name panasa-b4-registry-<uuid12> \
  --label panasa.b4-registry=1 \
  -p 127.0.0.1:<free port>:5000 \
  --read-only --tmpfs /tmp \
  -v <fresh temp dir>:/var/lib/registry \
  registry@sha256:<approved digest>
```
- Loopback only (`127.0.0.1`); never `0.0.0.0`. No authentication is configured, which is
  acceptable only because of loopback binding. The port is checked unreachable from the LAN
  interface before any push.
- Docker treats `127.0.0.0/8` as an insecure (HTTP) registry by default. cosign is run with
  `--allow-http-registry` for this host only.
- Unique container name and label (the same ownership pattern as the emulator fixture). Cleanup
  removes only this run's container.

## 3. Publish by digest (exact release artifacts)

1. `docker load` the **build-1 OCI archives** of the release (the artifacts already scanned and
   SBOM'd), runtime, control-plane and decision-authority.
2. Tag `127.0.0.1:<port>/panasa/<service>:rel-<sha>` and `docker push`.
3. **Assert** that the pushed manifest digest (`docker buildx imagetools inspect`) equals the
   build-1 manifest digest recorded in `phase3/BUILD_RECORD.md`. If any digest differs (re-compressed
   layers), **abort**, delete the registry and request the `crane`/`oras` fallback. Signing a
   different digest would break the requirement that signatures identify the exact final release
   artifact.
4. From here on, refer to images by digest only (`…/panasa/<service>@sha256:<digest>`).

## 4. Sign and attest (disposable keys; no transparency log)

Fresh key pairs are generated with a random `COSIGN_PASSWORD` held only in the process environment,
in a fresh temporary directory outside the repository, as in the rehearsal. All commands use
`--tlog-upload=false` and `--use-signing-config=false`.

- `cosign sign --key k.key <repo>@<digest>`
- `cosign attest --key k.key --type spdxjson --predicate <phase3 SBOM> <repo>@<digest>`
- `cosign attest --key k.key --type slsaprovenance1 --predicate <provenance predicate> <repo>@<digest>`

The provenance predicate's `subject.digest` must equal the image digest. This is checked before
attesting.

## 5. Verify after pull

1. Remove every local copy (`docker image rm` of the tags and digests).
2. `docker pull <repo>@<digest>`, and assert the digest is unchanged.
3. `cosign verify --key k.pub --insecure-ignore-tlog --allow-http-registry <repo>@<digest>`.
4. `cosign verify-attestation --type spdxjson` and `--type slsaprovenance1`, same flags.
   - Decode the payload.
   - Assert that the SBOM predicate's SHA-256 equals the committed SBOM evidence file.
   - Assert that the provenance subject digest equals the image digest.

## 6. Negative tests (each must fail verification)

| # | Case | Construction | Expected |
|---|---|---|---|
| N1 | Tampered image | rebuild one image with one extra byte in a layer; push under the same tag | new digest has no signature: `verify` fails; resolving the tag yields a digest that does not match the release record |
| N2 | Unsigned image | push decision-authority without signing it | `verify` fails ("no signatures found") |
| N3 | Wrongly signed | sign an image with a second disposable key | `verify --key k.pub` fails |
| N4 | Evaluation image | push `panasa/agent-runtime:f7-eval-profile`, never signed by policy | `verify` and `verify-attestation` with the release key fail |
| N5 | Signature transplant | copy the runtime's signature tag (`sha256-<digest>.sig`) to the eval image's signature tag | `verify` fails: the signed payload names a different digest |
| N6 | Tag swap | move `rel-<sha>` from the release digest to the eval image | resolving the tag gives a digest ≠ the release record; digest-pinned verification of the release still passes, the eval digest fails |
| N7 | Attestation substitution | attach an SBOM attestation signed by the wrong key | `verify-attestation` with the release key fails |

Each case's command, exit code and the relevant line of output are recorded, without key material.

## 7. Cleanup and key destruction (on success and on failure)

The whole procedure runs under a `trap` covering EXIT/INT/TERM that:
- stops and removes the registry container by its unique name;
- deletes the registry data directory;
- removes pulled and pushed tags and digests;
- unsets `COSIGN_PASSWORD`;
- overwrites and deletes the key directories.

Interruption recovery: a later run lists containers labelled `panasa.b4-registry=1` whose recorded
owner PID is dead, and removes only those.

After cleanup:
- `docker ps -a` shows no labelled container;
- the key directories are gone;
- gitleaks and TruffleHog plus the exact-value scan show no key or password in the evidence directory.

## 8. Evidence produced

`b4/registry_validation_results.txt` will contain:
- the registry digest;
- the pushed digests against the release record;
- verification and negative results;
- the cleanup check.

Signature and attestation bundles are kept as public artifacts only, together with the public key
marked REHEARSAL_ONLY.

## 9. What this does and does not show

It **shows** that the release digests can be published, signed and attested through an OCI registry,
and that verification after pull rejects tampered, unsigned, wrongly signed, transplanted and
evaluation images.

It **does not** validate ECR, KMS-backed signing keys, keyless or Fulcio identities, or the deployment
guard against a real registry. Those remain part of the real-AWS acceptance and the CI activation,
which is not approved.
