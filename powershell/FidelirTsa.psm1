# Fidelir Public TSA — PowerShell SDK (v1.0.0). Stateless and in-memory: no filesystem or environment access.
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

. "$PSScriptRoot/src/Config.ps1"
. "$PSScriptRoot/src/Asn1.ps1"
. "$PSScriptRoot/src/Transport.ps1"
. "$PSScriptRoot/src/Cms.ps1"
. "$PSScriptRoot/src/X509.ps1"
. "$PSScriptRoot/src/Models.ps1"
. "$PSScriptRoot/src/Verifier.ps1"
. "$PSScriptRoot/src/Client.ps1"

Export-ModuleMember -Function Invoke-FidelirStamp, Test-FidelirTimestamp, ConvertTo-FidelirJson
