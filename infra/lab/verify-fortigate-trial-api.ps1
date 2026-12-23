# Day 7 Risk Check (MASTER_BLUEPRINT Section 16 #1):
# Verifies whether your FortiGate-VM Permanent Evaluation License allows read-only REST API queries.
param(
    [Parameter(Mandatory = $true)]
    [string]$FortiGateIp,
    [Parameter(Mandatory = $true)]
    [string]$ReadOnlyApiToken
)

$ErrorActionPreference = "Stop"
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }

$headers = @{ Authorization = "Bearer $ReadOnlyApiToken" }
$endpoints = @(
    "https://$FortiGateIp/api/v2/monitor/system/status",
    "https://$FortiGateIp/api/v2/cmdb/firewall/policy",
    "https://$FortiGateIp/api/v2/monitor/user/device/query"
)

foreach ($url in $endpoints) {
    try {
        $resp = Invoke-RestMethod -Uri $url -Headers $headers -Method Get -TimeoutSec 5
        Write-Host "[PASS] $url -> status=$($resp.status)" -ForegroundColor Green
    } catch {
        Write-Host "[FAIL] $url -> $($_.Exception.Message)" -ForegroundColor Red
    }
}
