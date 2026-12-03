# Local AWS Emulator (optional)

The official [AWS Emulator](https://github.com/aws/aws-emulator), pinned and verified, for
**local integration testing only**. It is optional: the gate, development and production never
need it. Full documentation: `docs/architecture/D16C_AWS_EMULATOR_LOCAL_TESTING.md`.

**Never evidence of real AWS security.** It does not prove IAM, KMS key-policy, S3 Object Lock
compliance, cross-account custody or VPC isolation behaviour. Those stay in the customer
acceptance plan.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | Pinned Amazon Linux base digest; emulator `1.0.382-1`; AWS signature verified against the documented publishing-key fingerprint; SHA-256 pinned; telemetry off |
| `start.ps1` / `start.sh` | Start a container on `127.0.0.1:<port>` (default 9297), 2 GiB cap, idle timeout, then wait until ready |
| `stop.ps1` / `stop.sh` | Clean stop (the emulator deletes its per-run files; all resources are lost) |
| `check_ready.py` | Readiness: per-run files present and TLS-verified `GET /__admin/health` returns `ok` |
| `run_emulator_suite.py` | Run the providers-aws suite with `AWS_TEST_BACKEND=emulator` (each test gets a fresh emulator) |

Nothing generated is stored here. Each run writes its credentials, config and CA certificate to
`%USERPROFILE%\.aws\emulator\<port>\` (Windows) or `~/.aws/emulator/<port>/`, outside the
repository; they change every start and are deleted on a clean stop.

## Build (once, or when the pin changes)

```powershell
docker build -t panasa-aws-emulator:1.0.382 deploy/local/aws-emulator
```

The build downloads the RPM, its `.sig` and the AWS publishing key from `downloads.aws.com`
(public downloads, no AWS account or API call), refuses a fingerprint other than
`98BC F336 A3BE 53B7 34E9 67C5 2E5B F49B D940 F624`, verifies the signature and the pinned SHA-256.

To move the pin: pick a version from
`https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/versions.json` (`1.0.N.1` in that
list is file `aws-emulator-1.0.N-1-x86_64.rpm`), download it, record its SHA-256, update the
three `ARG`s, rebuild, rerun the emulator suite and review the compatibility matrix.

## Run the test suite against the emulator

```powershell
python deploy/local/aws-emulator/run_emulator_suite.py docs/architecture/evidence/<dir>
```

Or by hand in `packages/providers-aws`:

```powershell
$env:AWS_TEST_BACKEND = "emulator"
uv run --offline pytest -q
```

The test backend (`packages/providers-aws/tests/aws_emulator.py`) starts its own container per
test with a unique name (`panasa-aws-emulator-test-<port>-<id>`) on a free loopback port (pin one with
`PANASA_AWS_EMULATOR_TEST_PORT`), ownership labels and its own run-files directory under
`~/.aws/emulator-test/`; teardown waits until the container is gone and fails the test otherwise.
After an interrupted run, `python tests/aws_emulator.py cleanup` (in `packages/providers-aws`)
removes only containers whose owning test session has ended. The backend removes real-credential variables, replaces your AWS config with an empty
file, sets the endpoint for every client, refuses non-loopback sockets and aborts unless STS
reports account `000000000000`. It never falls back to moto or AWS.

## Use the emulator by hand

```powershell
powershell -File deploy/local/aws-emulator/start.ps1
$d = "$env:USERPROFILE\.aws\emulator\9297"
Remove-Item Env:AWS_ACCESS_KEY_ID, Env:AWS_SECRET_ACCESS_KEY, Env:AWS_SESSION_TOKEN, Env:AWS_PROFILE -ErrorAction SilentlyContinue
$env:AWS_ENDPOINT_URL = "https://127.0.0.1:9297"
$env:AWS_SHARED_CREDENTIALS_FILE = "$d\emulator_credentials"
$env:AWS_CA_BUNDLE = "$d\ca.pem"
$env:AWS_EC2_METADATA_DISABLED = "true"
$env:AWS_DISABLE_HOST_PREFIX_INJECTION = "true"
# ... aws sts get-caller-identity  -> Account 000000000000
powershell -File deploy/local/aws-emulator/stop.ps1
```

With the Panasa provider settings, use `PANASA_AWS_ENDPOINT_URL=https://127.0.0.1:9297` and a
non-production `RUNTIME_ENVIRONMENT` (production refuses any endpoint override).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Image panasa-aws-emulator:1.0.382 not found` | Build it (above) |
| `failed to connect to the docker API` | Docker Desktop is not running: start it |
| Build fails at `gpg` or `sha256sum -c` | The download changed or was tampered with: do NOT bypass; re-download, check the version, report it |
| `emulator serve failed: ... Address already in use` | Another emulator on that port: `stop.ps1 -Port <p>` or use another port |
| `SSL: CERTIFICATE_VERIFY_FAILED` | `AWS_CA_BUNDLE` points to an old `ca.pem`: the certificate changes on every start |
| `AccessDenied: Sign the request with the emulator credentials` | Real credentials in the environment override the emulator's: unset them |
| `Could not connect to ... data-127.0.0.1` | Host-prefix injection: set `AWS_DISABLE_HOST_PREFIX_INJECTION=true` |
| S3 Control calls fail to connect | Expected: the SDK prefixes the account id to the host; S3 Control cannot reach the emulator |
| Container exits with code 137 | Over the 2 GiB cap: resources are lost; restart |
| A new client cannot see a table just created (~3 s) | Emulator 1.0.382 fidelity quirk; the test helpers wait for visibility |
| Telemetry notice says "on" | It should say off (`-t off`, `EMULATOR_TELEMETRY=off`); check you started this image |
