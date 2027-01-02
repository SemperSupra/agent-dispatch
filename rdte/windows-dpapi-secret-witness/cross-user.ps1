# Run only under the disposable synthetic standard-user identity.
# Input: path to DPAPI ciphertext and public additional entropy; no plaintext.
param([Parameter(Mandatory=$true)][string]$WorkDir)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$result=@{schema='public.windows-dpapi-cross-sid/v1';wrong_user_denied=$false;ordinary_caller=$false}
try {
 $identity=[System.Security.Principal.WindowsIdentity]::GetCurrent()
 $principal=New-Object System.Security.Principal.WindowsPrincipal($identity)
 $result.ordinary_caller=-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
 Add-Type -AssemblyName System.Security
 $cipher=[IO.File]::ReadAllBytes((Join-Path $WorkDir 'cipher.bin'))
 $entropy=[IO.File]::ReadAllBytes((Join-Path $WorkDir 'entropy.bin'))
 try{
  $plain=[Security.Cryptography.ProtectedData]::Unprotect($cipher,$entropy,
       [Security.Cryptography.DataProtectionScope]::CurrentUser)
  [Array]::Clear($plain,0,$plain.Length)
  $result.wrong_user_denied=$false
 }catch [System.Security.Cryptography.CryptographicException] {
  $result.wrong_user_denied=$true
 }
}finally {
 # Only boolean outcome, never the target's SID, secret, password, ciphertext or keys.
 $result | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $WorkDir 'child-result.json') -Encoding UTF8
}
