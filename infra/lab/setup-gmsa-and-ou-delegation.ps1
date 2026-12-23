# Day 7 Virtual Lab Script: Provision gMSA for Sanad SiteSensor + Optional Scoped OU Delegation
# NEVER grants Domain Admins (MASTER_BLUEPRINT Decision D5 & Section 5.1)
param(
    [string]$GmsaName = "SanadSensor",
    [Parameter(Mandatory = $true)]
    [string]$MemberServerSamAccountName,
    [string]$DelegatedOuDistinguishedName = ""
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory

Write-Host "[1/4] Verifying KDS Root Key for gMSA..." -ForegroundColor Cyan
if (-not (Get-KdsRootKey)) {
    # Lab-only immediate effective time (-10 hours) so gMSA works right away in Virtual Lab
    Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null
}

Write-Host "[2/4] Creating gMSA '$GmsaName' allowed ONLY on member server '$MemberServerSamAccountName'..." -ForegroundColor Cyan
$domainDns = (Get-ADDomain).DNSRoot
if (-not (Get-ADServiceAccount -Filter "Name -eq '$GmsaName'" -ErrorAction SilentlyContinue)) {
    New-ADServiceAccount `
        -Name $GmsaName `
        -DNSHostName "$GmsaName.$domainDns" `
        -PrincipalsAllowedToRetrieveManagedPassword $MemberServerSamAccountName
}

Write-Host "[3/4] Granting Read-Only Assessor groups (DHCP Users + Event Log Readers)..." -ForegroundColor Cyan
Add-ADGroupMember -Identity "DHCP Users" -Members "$GmsaName$" -ErrorAction SilentlyContinue
Add-ADGroupMember -Identity "Event Log Readers" -Members "$GmsaName$" -ErrorAction SilentlyContinue

if (-not [string]::IsNullOrWhiteSpace($DelegatedOuDistinguishedName)) {
    Write-Host "[4/4] Delegating scoped Operator permissions ONLY on OU: $DelegatedOuDistinguishedName" -ForegroundColor Yellow
    dsacls $DelegatedOuDistinguishedName /I:T /G "$domainDns\$GmsaName$:CCDC;user"
    dsacls $DelegatedOuDistinguishedName /I:T /G "$domainDns\$GmsaName$:CCDC;organizationalUnit"
    dsacls $DelegatedOuDistinguishedName /I:T /G "$domainDns\$GmsaName$:RPWP;userAccountControl;user"
    Add-ADGroupMember -Identity "Group Policy Creator Owners" -Members "$GmsaName$" -ErrorAction SilentlyContinue
} else {
    Write-Host "[4/4] Skipped OU write delegation (keeping strict Read-Only Assessor mode)." -ForegroundColor Green
}

Write-Host "Done. Next on the Member Server, run: Install-ADServiceAccount -Identity $GmsaName" -ForegroundColor Green
