param([switch]$SmokeTest)

$ErrorActionPreference = 'Stop'
$credentialPath = Join-Path $env:LOCALAPPDATA 'gate-gmail-credential.xml'
$credential = Import-Clixml -LiteralPath $credentialPath

$env:GATE_SMTP_MODE = 'starttls'
$env:GATE_SMTP_HOST = 'smtp.gmail.com'
$env:GATE_SMTP_PORT = '587'
$env:GATE_SMTP_USER = $credential.UserName
$env:GATE_SMTP_FROM = $credential.UserName
$env:GATE_SMTP_TO = 'ayeshaamjadali7801@gmail.com'
$env:GATE_SMTP_PASSWORD = $credential.GetNetworkCredential().Password -replace '\s', ''

Set-Location (Split-Path -Parent $PSScriptRoot)

if ($SmokeTest) {
    py -3 .\lab\crs_alerts.py --smoke-test
} else {
    py -3 .\lab\crs_alerts.py
}
exit $LASTEXITCODE
