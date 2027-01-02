# Synthetic native Windows local SAM authentication witness, standard hosted runner.
# No private source, real users, credentials in logs, or persistent system policy changes.
# All users/groups exist only for the lifetime of this disposable hosted VM.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot 'results') | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
$ident = ([guid]::NewGuid().ToString('N')).Substring(0,9)
$user = "authfixture$ident"
$group = "authgroup$ident"
$random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
function NewFixturePassword {
  $bytes = New-Object byte[] 32
  $random.GetBytes($bytes)
  try { return [Convert]::ToBase64String($bytes) }
  finally { [Array]::Clear($bytes,0,$bytes.Length) }
}
$pw1 = NewFixturePassword
$pw2 = NewFixturePassword
$pw3 = NewFixturePassword
$done = $false
$createdGroup = $false
$createdUser = $false
$firstSid = $null
function Record-Check([string]$Name,[bool]$Pass,[string]$Detail = '') {
  $entry = @{name=$Name; result=$(if($Pass){'PASS'}else{'FAIL'}); detail=$Detail}
  $results.Add($entry)
  if (-not $Pass) { throw "Synthetic witness failed: $Name" }
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
public sealed class SyntheticLocalLogon {
    [DllImport("advapi32.dll", EntryPoint="LogonUserW", CharSet=CharSet.Unicode, SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUser(string username, string domain, string password, int logonType, int provider, out IntPtr token);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
    public static bool Authenticate(string username, string password, out string sid, out int nativeError) {
        IntPtr token = IntPtr.Zero;
        sid = "";
        nativeError = 0;
        // '.' restricts the lookup to this local computer. LOGON32_LOGON_NETWORK=3.
        bool success = LogonUser(username, ".", password, 3, 0, out token);
        if (!success) { nativeError = Marshal.GetLastWin32Error(); return false; }
        try {
            using (var identity = new WindowsIdentity(token)) {
                if (identity.User != null) sid = identity.User.Value;
            }
        } finally { if (token != IntPtr.Zero) CloseHandle(token); }
        return true;
    }
}
'@
function Probe([string]$password) {
  $sid = ''; $nativeError = 0
  $accepted = [SyntheticLocalLogon]::Authenticate($user, $password, [ref]$sid, [ref]$nativeError)
  return @{accepted=$accepted; sid=$sid; native_error=$nativeError}
}
$report = @{
  schema = 'public.synthetic-windows-local-sam/v1'
  platform='windows'
  fixture='native Win32 LogonUserW local-only'
  private_product_tested=$false
  logged_credentials=$false
  checks=$results
  cleanup='pending'
  qualification='synthetic hosted Windows caller; not native HLIB broker'
}
try {
  $os = Get-CimInstance Win32_OperatingSystem
  $report.os_build = $os.BuildNumber
  $report.os_caption = $os.Caption
  $report.machine_role = 'ephemeral standard GHA runner'
  $caller = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = [Security.Principal.WindowsPrincipal]::new($caller)
  $report.caller_is_administrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

  New-LocalGroup -Name $group -Description 'Ephemeral synthetic authentication witness' | Out-Null
  $createdGroup = $true
  New-LocalUser -Name $user -Password (ConvertTo-SecureString $pw1 -AsPlainText -Force) -Description 'Ephemeral synthetic authentication witness' -PasswordNeverExpires | Out-Null
  $createdUser = $true
  $firstSid = (Get-LocalUser -Name $user).SID.Value
  Record-Check 'local account and unique SID created' (![string]::IsNullOrWhiteSpace($firstSid))

  $a = Probe $pw1
  Record-Check 'correct local SAM password accepted' ($a.accepted -and $a.sid -eq $firstSid) "native_error=$($a.native_error)"
  $a = Probe $pw2
  Record-Check 'wrong password refused' (!$a.accepted) "native_error=$($a.native_error)"
  # Explicitly local-only: a domain-qualified username is not an admissible local name.
  $foreign='DOMAIN\'+$user
  $domainSid=''; $domainErr=0
  $domainOK=[SyntheticLocalLogon]::Authenticate($foreign,$pw1,[ref]$domainSid,[ref]$domainErr)
  Record-Check 'domain-qualified username refused by local-only path' (!$domainOK) "native_error=$domainErr"

  Set-LocalUser -Name $user -Password (ConvertTo-SecureString $pw2 -AsPlainText -Force)
  $a = Probe $pw1
  Record-Check 'old local password refused after rotation' (!$a.accepted) "native_error=$($a.native_error)"
  $a = Probe $pw2
  Record-Check 'rotated local password accepted' ($a.accepted -and $a.sid -eq $firstSid) "native_error=$($a.native_error)"

  Add-LocalGroupMember -Group $group -Member $user
  $found = @(Get-LocalGroupMember -Group $group | Where-Object { $_.SID.Value -eq $firstSid }).Count
  Record-Check 'group membership visible in native SAM' ($found -eq 1)
  Remove-LocalGroupMember -Group $group -Member $user
  $found = @(Get-LocalGroupMember -Group $group | Where-Object { $_.SID.Value -eq $firstSid }).Count
  Record-Check 'group membership removal is observable' ($found -eq 0)

  Disable-LocalUser -Name $user
  $a = Probe $pw2
  Record-Check 'disabled local account refused' (!$a.accepted) "native_error=$($a.native_error)"
  Enable-LocalUser -Name $user
  $a = Probe $pw2
  Record-Check 're-enabled account accepts valid password' ($a.accepted -and $a.sid -eq $firstSid) "native_error=$($a.native_error)"

  Remove-LocalUser -Name $user
  $createdUser = $false
  $a = Probe $pw2
  Record-Check 'deleted native user refused' (!$a.accepted) "native_error=$($a.native_error)"
  New-LocalUser -Name $user -Password (ConvertTo-SecureString $pw3 -AsPlainText -Force) -Description 'Second incarnation synthetic fixture' -PasswordNeverExpires | Out-Null
  $createdUser = $true
  $secondSid=(Get-LocalUser -Name $user).SID.Value
  Record-Check 'recreated username gets a different native SID' ($secondSid -ne $firstSid)
  $a = Probe $pw2
  Record-Check 'recreated account refuses prior incarnation password' (!$a.accepted) "native_error=$($a.native_error)"
  $a = Probe $pw3
  Record-Check 'recreated account accepts current password' ($a.accepted -and $a.sid -eq $secondSid) "native_error=$($a.native_error)"

  $report.result='PASS'
} catch {
  $report.result='FAIL'
  $report.failure_class=$_.Exception.GetType().Name
  # Avoid echoing exception text: it could contain a synthetic credential.
} finally {
  try {
    if ($createdUser) { Remove-LocalUser -Name $user -ErrorAction Stop; $createdUser=$false }
    if ($createdGroup) { Remove-LocalGroup -Name $group -ErrorAction Stop; $createdGroup=$false }
    $accountGone=@(Get-LocalUser -Name $user -ErrorAction SilentlyContinue).Count -eq 0
    $groupGone=@(Get-LocalGroup -Name $group -ErrorAction SilentlyContinue).Count -eq 0
    $report.cleanup = $(if ($accountGone -and $groupGone) { 'PASS' } else { 'FAIL' })
  } catch { $report.cleanup='FAIL' }
  $pw1='';$pw2='';$pw3=''
  $random.Dispose()
  $path=Join-Path $PSScriptRoot 'results/windows-report.json'
  $report | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $path -Encoding utf8
  Write-Output ("RESULT={0} CASES={1} CLEANUP={2} PRIVATE_PRODUCT_TESTED=false" -f $report.result,$results.Count,$report.cleanup)
  if($report.result -ne 'PASS' -or $report.cleanup -ne 'PASS'){exit 1}
}
