# Disposable public Windows hosted-runner standard-user launch witness.
# Synthetic local account; no private product, passwords in logs/argv, or policy changes.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$results=[System.Collections.Generic.List[object]]::new()
function Assert-Case([string]$name,[bool]$passed,[string]$detail=''){
  $results.Add(@{name=$name;result=$(if($passed){'PASS'}else{'FAIL'});detail=$detail})
  if(!$passed){throw "standard-user fixture check failed: $name"}
}
$baseId=([guid]::NewGuid().ToString('N')).Substring(0,9)
$username="nonadmin$baseId"
$owned=Join-Path $env:PUBLIC ("HLIB-Standard-Caller-"+$baseId)
$codeFile=Join-Path $owned "whoami-probe.ps1"
$receipt=Join-Path $owned "result.json"
$createdUser=$false;$createdDir=$false
$report=@{schema='public.synthetic-windows-ordinary-caller/v1';result='INCOMPLETE';
          private_product_tested=$false;synthetic_only=$true;caller_context='';checks=$results;cleanup='pending'}
try{
  $parent=[Security.Principal.WindowsIdentity]::GetCurrent()
  $report.caller_context=$(if($parent.Name -eq 'NT AUTHORITY\SYSTEM'){'LOCAL_SYSTEM'}else{'NON_SYSTEM'})
  Assert-Case 'fixture process is not LocalSystem' ($parent.Name -ne 'NT AUTHORITY\SYSTEM')
  $buf=New-Object byte[] 32
  $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
  try{$rng.GetBytes($buf);$password=[Convert]::ToBase64String($buf)}
  finally{[Array]::Clear($buf,0,$buf.Length);$rng.Dispose()}
  $secure=ConvertTo-SecureString $password -AsPlainText -Force
  $local=New-LocalUser -Name $username -Password $secure -PasswordNeverExpires -Description 'Ephemeral standard-user process test'
  $createdUser=$true
  Assert-Case 'created synthetic local account with SID' ($local.SID.Value -match '^S-1-5-21-')
  New-Item -ItemType Directory -Force -Path $owned | Out-Null
  $createdDir=$true
  # Scope an ACL to a newly created fixture directory only; no host logon
  # rights, local security policy, profiles, accounts or firewall mutations.
  $rule=New-Object System.Security.AccessControl.FileSystemAccessRule(
      "$env:COMPUTERNAME\$username", 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
  $acl=Get-Acl -LiteralPath $owned
  $acl.AddAccessRule($rule)
  Set-Acl -LiteralPath $owned -AclObject $acl
  $payload=@'
param([string]$Receipt)
$ErrorActionPreference='Stop'
$me=[System.Security.Principal.WindowsIdentity]::GetCurrent()
$p=[System.Security.Principal.WindowsPrincipal]::new($me)
$obj=@{schema='public.synthetic-ordinary-token/v1';sid=$me.User.Value;
        is_administrator=$p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator);
        identity_verified=$me.IsAuthenticated}
$obj | ConvertTo-Json -Compress | Set-Content -LiteralPath $Receipt -Encoding utf8
'@
  Set-Content -LiteralPath $codeFile -Value $payload -Encoding UTF8
  $cred=[System.Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$username",$secure)
  $shell=(Get-Command pwsh).Source
  $proc=Start-Process -FilePath $shell -Credential $cred -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-File',$codeFile,$receipt) -PassThru -Wait -ErrorAction Stop
  Assert-Case 'supported native credential launch exited successfully' ($proc.ExitCode -eq 0) ("exit="+$proc.ExitCode)
  Assert-Case 'ordinary process produced owned authenticated token receipt' (Test-Path -LiteralPath $receipt)
  $token=Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
  Assert-Case 'ordinary token SID matches created local account' ($token.sid -eq $local.SID.Value)
  Assert-Case 'ordinary token is not administrator' ($token.is_administrator -eq $false)
  Assert-Case 'ordinary token reports authenticated identity' ($token.identity_verified -eq $true)
  $report.result='PASS'
}catch{
  $report.result='FAIL'
  $report.failure_class=$_.Exception.GetType().Name
  $report.failure_phase=if(Test-Path -LiteralPath $receipt){'receipt_verification'}else{'process_launch_or_setup'}
}finally{
  $password='';$secure=$null
  try{
    if($createdUser){Remove-LocalUser -Name $username -ErrorAction Stop;$createdUser=$false}
    if($createdDir){Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction Stop;$createdDir=$false}
    $gone=@(Get-LocalUser -Name $username -ErrorAction SilentlyContinue).Count -eq 0
    $dirGone=!(Test-Path -LiteralPath $owned)
    $report.cleanup=$(if($gone -and $dirGone){'PASS'}else{'FAIL'})
  }catch{$report.cleanup='FAIL'}
  $out=Join-Path $PSScriptRoot 'results'
  New-Item -ItemType Directory -Path $out -Force | Out-Null
  $report | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $out 'windows-ordinary-caller.json') -Encoding UTF8
  Write-Output ("RESULT={0} CASES={1} CLEANUP={2} SYNTHETIC_ONLY=true" -f $report.result,$results.Count,$report.cleanup)
  if($report.result -ne 'PASS' -or $report.cleanup -ne 'PASS'){exit 1}
}
