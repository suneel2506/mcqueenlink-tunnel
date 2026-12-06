# MCQUEENLINK Tunnel — Windows Service Registration Reference Script
# Run from an elevated PowerShell prompt after building or installing mcqueenlink-agent.exe

param(
    [Parameter(Mandatory=$true)][string]$OrgId,
    [Parameter(Mandatory=$true)][string]$ConnectorId,
    [Parameter(Mandatory=$false)][string]$EnrollToken = "",
    [Parameter(Mandatory=$false)][string]$ControlUrl = "http://127.0.0.1:8080",
    [Parameter(Mandatory=$false)][string]$RelayAddr = "127.0.0.1:9443",
    [Parameter(Mandatory=$false)][string]$BinaryPath = "C:\Program Files\MCQueenLink\mcqueenlink-agent.exe"
)

$ErrorActionPreference = "Stop"
$ConfigDir = Join-Path $env:ProgramData "MCQueenLink"
$CredsFile = Join-Path $ConfigDir "agent-credentials.json"

New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null

# Restrict directory ACL to SYSTEM and Administrators
$acl = Get-Acl $ConfigDir
$acl.SetAccessRuleProtection($true, $false)
$systemRule = New-Object System.Security.AccessControl.FileSystemAccessRule("NT AUTHORITY\SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
$adminRule  = New-Object System.Security.AccessControl.FileSystemAccessRule("BUILTIN\Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
$acl.AddAccessRule($systemRule)
$acl.AddAccessRule($adminRule)
Set-Acl -Path $ConfigDir -AclObject $acl

$ServiceArgs = "-org-id `"$OrgId`" -connector-id `"$ConnectorId`" -credentials-file `"$CredsFile`" -control-url `"$ControlUrl`" -relay-addr `"$RelayAddr`""
if ($EnrollToken -ne "") {
    $ServiceArgs += " -enroll-token `"$EnrollToken`""
}

New-Service -Name "MCQueenLinkAgent" `
    -BinaryPathName "`"$BinaryPath`" $ServiceArgs" `
    -DisplayName "MCQUEENLINK Tunnel Connector Agent" `
    -Description "Persistent outbound TLS 1.3 tunnel connector agent for MCQUEENLINK Tunnel." `
    -StartupType Automatic

Start-Service -Name "MCQueenLinkAgent"
Write-Host "MCQueenLinkAgent service installed and started."
