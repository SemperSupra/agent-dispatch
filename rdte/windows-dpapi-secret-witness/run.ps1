# Actual Windows-native DPAPI CurrentUser custody and cross-SID access witness.
# Public standard windows-2025 runner, Windows PowerShell 5.1, synthetic only.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Security
$checks=New-Object System.Collections.Generic.List[object]
function Check([string]$label,[bool]$pass,[string]$detail='') {
 $checks.Add(@{name=$label;result=$(if($pass){'PASS'}else{'FAIL'});detail=$detail})
 if(!$pass){throw "synthetic DPAPI test failed: $label"}
}
$nonce=([guid]::NewGuid().ToString('N')).Substring(0,9)
$username='dpapitest'+$nonce
$scratch=Join-Path $env:PUBLIC ('HLIB-DPAPI-'+$nonce)
$secret=New-Object byte[] 64
$entropy=New-Object byte[] 24
$wrong=New-Object byte[] 24
$passwordBytes=New-Object byte[] 36
$random=[Security.Cryptography.RandomNumberGenerator]::Create()
$createdUser=$false;$createdDir=$false;$cipher=$null
$report=@{schema='public.windows-native-dpapi/v1';os='windows-2025';
  scope='CurrentUser local DPAPI; synthetic host account only';
  private_product_tested=$false;no_real_secrets=$true;plaintext_in_artifact=$false;
  checks=$checks;result='INCOMPLETE';cleanup='pending'}
try {
 $caller=[Security.Principal.WindowsIdentity]::GetCurrent()
 Check 'test parent runs outside LocalSystem' ($caller.Name -ne 'NT AUTHORITY\SYSTEM')
 $report.ps_version=$PSVersionTable.PSVersion.ToString()
 Check 'native Windows PowerShell 5.1' ($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSEdition -eq 'Desktop')
 $random.GetBytes($secret);$random.GetBytes($entropy);$random.GetBytes($wrong)
 $random.GetBytes($passwordBytes)
 $password=[Convert]::ToBase64String($passwordBytes)
 $secure=ConvertTo-SecureString $password -AsPlainText -Force
 $cipher=[Security.Cryptography.ProtectedData]::Protect($secret,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
 Check 'native DPAPI encrypted bytes differ from plaintext' ($cipher.Length -gt $secret.Length -and -not [System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($cipher,$secret))
 $plain=[Security.Cryptography.ProtectedData]::Unprotect($cipher,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
 Check 'same Windows user can restore native DPAPI protected bytes' ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($plain,$secret))
 [Array]::Clear($plain,0,$plain.Length)
 # Windows DPAPI header bytes are not all integrity-protected. Preserve
 # that observed behavior, then flip the final encrypted/authenticated portion
 # for a meaningful tamper-rejection assertion.
 $headerMutated=[byte[]]$cipher.Clone()
 $headerMutated[10]=$headerMutated[10] -bxor 1
 $report.header_mutation_accepted=$false
 try{
  $v=[Security.Cryptography.ProtectedData]::Unprotect($headerMutated,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
  [Array]::Clear($v,0,$v.Length)
  $report.header_mutation_accepted=$true
 }catch [System.Security.Cryptography.CryptographicException] {}
 $mutated=[byte[]]$cipher.Clone()
 $mutated[$mutated.Length-1]=$mutated[$mutated.Length-1] -bxor 1
 $tamperDenied=$false
 try{ $v=[Security.Cryptography.ProtectedData]::Unprotect($mutated,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Array]::Clear($v,0,$v.Length) }
 catch [System.Security.Cryptography.CryptographicException]{$tamperDenied=$true}
 Check 'tampered protected payload is rejected by native DPAPI' $tamperDenied
 $wrongEntropyDenied=$false
 try{ $v=[Security.Cryptography.ProtectedData]::Unprotect($cipher,$wrong,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Array]::Clear($v,0,$v.Length)}
 catch [System.Security.Cryptography.CryptographicException]{$wrongEntropyDenied=$true}
 Check 'wrong additional entropy rejected' $wrongEntropyDenied
 New-Item -ItemType Directory -Path $scratch | Out-Null;$createdDir=$true
 [IO.File]::WriteAllBytes((Join-Path $scratch 'cipher.bin'),$cipher)
 [IO.File]::WriteAllBytes((Join-Path $scratch 'entropy.bin'),$entropy)
 $u=New-LocalUser -Name $username -Password $secure -PasswordNeverExpires -Description 'Synthetic DPAPI cross-user fixture'
 $createdUser=$true
 $rule=New-Object Security.AccessControl.FileSystemAccessRule("$env:COMPUTERNAME\$username",'Modify','ContainerInherit,ObjectInherit','None','Allow')
 $acl=Get-Acl -LiteralPath $scratch
 $acl.AddAccessRule($rule);Set-Acl -LiteralPath $scratch -AclObject $acl
 $launcher=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 $child=Join-Path $PSScriptRoot 'cross-user.ps1'
 $credential=New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$username",$secure)
 $process=Start-Process -FilePath $launcher -Credential $credential -ArgumentList @('-NoLogo','-NoProfile','-NonInteractive','-File',$child,$scratch) -Wait -PassThru
 Check 'synthetic ordinary-user PowerShell child started' ($process.ExitCode -eq 0)
 $childReceipt=Join-Path $scratch 'child-result.json'
 Check 'cross-user DPAPI test returned receipt' (Test-Path -LiteralPath $childReceipt)
 $childData=Get-Content -LiteralPath $childReceipt -Raw | ConvertFrom-Json
 Check 'different Windows local SID cannot decrypt CurrentUser DPAPI blob' ($childData.wrong_user_denied -eq $true)
 Check 'cross-user DPAPI challenger is not administrator' ($childData.ordinary_caller -eq $true)
 $report.result='PASS'
}catch{
 $report.result='FAIL'
 $report.failure_class=$_.Exception.GetType().Name
 $report.failure_phase='native_dpapi_or_cross_sid'
}finally{
 [Array]::Clear($secret,0,$secret.Length);[Array]::Clear($entropy,0,$entropy.Length)
 [Array]::Clear($wrong,0,$wrong.Length);[Array]::Clear($passwordBytes,0,$passwordBytes.Length)
 if($cipher){[Array]::Clear($cipher,0,$cipher.Length)}
 $password='';$secure=$null;$random.Dispose()
 if($createdUser){Remove-LocalUser -Name $username -ErrorAction SilentlyContinue}
 if($createdDir){Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue}
 $removed=@(Get-LocalUser -Name $username -ErrorAction SilentlyContinue).Count -eq 0
 $report.cleanup=$(if($removed -and -not(Test-Path -LiteralPath $scratch)){'PASS'}else{'FAIL'})
 $out=Join-Path $PSScriptRoot 'results'
 New-Item -ItemType Directory -Path $out -Force | Out-Null
 $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'dpapi-report.json') -Encoding UTF8
 Write-Output ("RESULT={0} CASES={1} CLEANUP={2} PRIVATE_PRODUCT_TESTED=false" -f $report.result,$checks.Count,$report.cleanup)
 if($report.result -ne 'PASS' -or $report.cleanup -ne 'PASS'){exit 1}
}
