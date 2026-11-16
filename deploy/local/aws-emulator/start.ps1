# Start the local AWS Emulator container (LOCAL integration testing only).
# Binds 127.0.0.1 only, telemetry off, 2 GiB memory cap, idle timeout. The emulator writes this
# run's credentials, config and CA certificate to %USERPROFILE%\.aws\emulator\<port>\ (outside
# the repository; never commit them). Nothing here contacts AWS.
#
#   powershell -File deploy/local/aws-emulator/start.ps1 [-Port 9297] [-IdleTimeout 3600]
param(
    [int]$Port = 9297,
    [string]$Image = "panasa-aws-emulator:1.0.382",
    [int]$IdleTimeout = 3600
)
$ErrorActionPreference = "Stop"
$name = "panasa-aws-emulator-$Port"
$shared = Join-Path $env:USERPROFILE ".aws\emulator"
New-Item -ItemType Directory -Force $shared | Out-Null

docker image inspect $Image *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Image $Image not found. Build it: docker build -t $Image deploy/local/aws-emulator"
}
docker run -d --rm --name $name --memory=2g --memory-swap=2g `
    -p "127.0.0.1:${Port}:${Port}" `
    -v "${shared}:/home/emulator/.aws/emulator" `
    -e EMULATOR_TELEMETRY=off `
    $Image -p $Port --idle-timeout $IdleTimeout | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Error "docker run failed for $name" }

python (Join-Path $PSScriptRoot "check_ready.py") --port $Port --timeout 60
if ($LASTEXITCODE -ne 0) {
    docker logs $name 2>&1 | Select-Object -Last 20
    Write-Error "aws-emulator did not become ready"
}
$dir = Join-Path $shared $Port
Write-Output "Set these in the shell that runs emulator tests (see README.md):"
Write-Output "  `$env:AWS_TEST_BACKEND = 'emulator'"
Write-Output "  `$env:PANASA_AWS_EMULATOR_PORT = '$Port'"
Write-Output "Emulator files: $dir"
