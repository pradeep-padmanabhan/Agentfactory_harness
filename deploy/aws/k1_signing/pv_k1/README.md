# PV-K1 acceptance package

**For:** the customer's AWS administrators and the Panasa architecture reviewers.
**Status:** prepared, never run. Running it needs the customer's target account and a separate approval. Nothing here deploys anything.

PV-K1 proves, **in the customer's target account**, that the K-1 signing keys exist exactly as approved:
- the algorithm split K1-D1: ECDSA P-256 for approval items and trust documents, Ed25519 for operator assertions;
- each key bound to one purpose, tenant and environment;
- only its bound role can sign, everyone else is refused;
- KMS signs the way the verifiers expect.

Passing local or emulated tests never closes PV-K1.

## 1. Prerequisites (customer)

1. **Approval** to create the K-1 keys in the target account (`deploy/aws/k1_signing`, applied by the customer's pipeline).
2. **Credential profiles**, configured in the AWS CLI of the machine that runs PV-K1: a reader, one signer per signing role, and one unauthorised principal. For each key, reader, signer and unauthorised must be three different principals (`check-config` refuses otherwise):

| Profile | Principal | Needs |
|---|---|---|
| `reader_profile` | A read-only reviewer role | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:GetKeyPolicy`, `kms:ListResourceTags` on the keys |
| `signer_profile` (per key) | The key's bound signer: approval system, Factory task or trust signer | What the key policy grants it |
| `unauthorised_profile` | Any other role in the account, e.g. a key admin | Nothing; it must be refused |

3. Python with `panasa-providers-aws` installed (its `.venv`).

## 2. Steps

```bash
# 1. Fill in the configuration (no credentials in it)
cp pv_k1_config.example.json pv_k1_config.json      # edit: account, region, key ARNs, roles, profiles

# 2. Check it offline (no AWS call)
python -m panasa_providers_aws.pv_k1 check-config --config pv_k1_config.json

# 3. Run in the target account (read-only, plus ONE signature per key over a
#    domain-separated validation message that no verifier accepts as an item)
python -m panasa_providers_aws.pv_k1 run --config pv_k1_config.json --out pv_k1_report.json
#    or, as acceptance tests:
PANASA_PV_K1_CONFIG=pv_k1_config.json python -m pytest tests/test_pv_k1_live.py -v

# 4. The reviewer verifies the returned report offline
python -m panasa_providers_aws.pv_k1 verify-report --config pv_k1_config.json --report pv_k1_report.json
```

`verify-report` prints `accepted`, the reasons for any refusal, and `report_sha256`. Record the digest with the acceptance decision, so the report reviewed is provably the one accepted.

## 3. Acceptance criteria (all must hold, for every key)

`verify_report` refuses a report if **any** required check is missing or failed, if a configured key is absent, if the report names another account or region, or if a key's ARN, purpose, algorithm, tenant or environment differs from the configuration.

| Area | Required checks |
|---|---|
| Key | `key_arn_in_target_account_and_region`, `key_enabled`, `key_usage_sign_verify`, `key_spec`, `single_region`, `origin` (`AWS_KMS` or `AWS_CLOUDHSM`) |
| Binding | `binding_tags` (`panasa:purpose`, `panasa:tenant`, `panasa:environment`, `panasa:key-id`) |
| Public key | `public_key_names_the_key`, `signing_algorithm_offered` (**confirms Ed25519 availability in the region**), `public_key_type` |
| Key policy | `signer_allowed_to_sign`, `no_other_principal_allowed_to_sign`, `no_wildcard_principal_allow`, `sign_denied_to_every_other_principal`, `signing_algorithm_pinned`, `message_type_pinned`, `other_accounts_denied` |
| In practice | `signer_dry_run_permitted` (DryRun: `DryRunOperationException`), `unauthorised_principal_denied` (`AccessDeniedException`) |
| Signature | `live_signature_verifies`: the signature verifies locally with the exported key and has the expected encoding (raw 64-byte Ed25519; DER ECDSA). For ECDSA this proves KMS `MessageType=DIGEST` signs the given digest **once**. |

## 4. Evidence handling

- The report contains ids, ARNs and PASS/FAIL details only: never key material, signatures or credentials.
- **Keep:** `pv_k1_config.json`, `pv_k1_report.json`, the `verify-report` output and the report digest. File them under `docs/architecture/evidence/` once they are returned.
- **A failed run is evidence too.** Keep it, fix the cause in the customer account, and re-run with a new report. Never edit a report.

## 5. What PV-K1 does not cover

- Applying `k1_signing` or `k2_trust` (D-1).
- The SCP (customer organisation).
- The trust-root bootstrap distribution.
- Real-VPC validation.
- Wiring any signer into a service.

Each needs its own approval.
