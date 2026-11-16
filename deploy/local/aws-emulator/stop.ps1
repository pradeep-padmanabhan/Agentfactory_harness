# Stop the local AWS Emulator container. A clean stop (SIGTERM) makes the emulator delete its
# per-run files under %USERPROFILE%\.aws\emulator\<port>\; all emulated resources are lost.
#
#   powershell -File deploy/local/aws-emulator/stop.ps1 [-Port 9297]
param([int]$Port = 9297)
$name = "panasa-aws-emulator-$Port"
docker stop --time 10 $name *> $null
if ($LASTEXITCODE -eq 0) { Write-Output "stopped $name" } else { Write-Output "$name was not running" }
