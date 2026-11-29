param([Parameter(Mandatory)][string]$ApiRoot)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($identity.IsSystem) { throw 'HOSTED_CALLER_IS_LOCALSYSTEM' }

$nonce = [Guid]::NewGuid().ToString('N').Substring(0, 12)
$name = "wbu$nonce"
$outputRoot = Join-Path $env:PUBLIC "winbot-user-$nonce"
$account = $null
$directoryCreated = $false

function Grant-FixtureAccess($Path, $Sid, $Rights) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        $Sid, $Rights, 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl = Get-Acl -LiteralPath $Path
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

try {
    $secret = New-Object byte[] 24
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($secret)
        $password = ConvertTo-SecureString ("Wb!" + [Convert]::ToBase64String($secret)) -AsPlainText -Force
    } finally {
        [Array]::Clear($secret, 0, $secret.Length)
        $rng.Dispose()
    }
    $account = New-LocalUser -Name $name -Password $password -Description 'Disposable hosted WinBot API witness'
    if (Test-Path -LiteralPath $outputRoot) { throw 'HOSTED_USER_FIXTURE_PATH_COLLISION' }
    New-Item -ItemType Directory -Path $outputRoot | Out-Null
    $directoryCreated = $true
    Grant-FixtureAccess $ApiRoot $account.SID ReadAndExecute
    Grant-FixtureAccess $outputRoot $account.SID Modify

    $child = Join-Path $ApiRoot 'witness.ps1'
    @'
param([string]$ApiRoot, [string]$OutputRoot)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (!$identity.IsAuthenticated -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    exit 17
}
$env:TEMP = $OutputRoot
$env:TMP = $OutputRoot
$start = @{
    FilePath = Join-Path $ApiRoot 'python\python.exe'
    WorkingDirectory = Join-Path $ApiRoot 'api'
    ArgumentList = 'run_smoke.py'
    RedirectStandardOutput = Join-Path $OutputRoot 'smoke.stdout'
    RedirectStandardError = Join-Path $OutputRoot 'smoke.stderr'
    PassThru = $true
    Wait = $true
}
$run = Start-Process @start
if ($run.ExitCode -ne 0) { exit $run.ExitCode }
$lines = @(Get-Content -LiteralPath $start.RedirectStandardOutput)
if ($lines -notcontains 'WINBOT_API_SMOKE_PASS: native Windows health, API key and control denial' -or
    $lines -notcontains 'WINBOT_API_SERVER_STOPPED') { exit 18 }
[pscustomobject]@{ sid=$identity.User.Value; api_pass=$true; api_process_stopped=$true } |
    ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $OutputRoot 'token.json') -Encoding UTF8
'@ | Set-Content -LiteralPath $child -Encoding UTF8

    $credential = [PSCredential]::new("$env:COMPUTERNAME\$name", $password)
    $shell = (Get-Command pwsh -ErrorAction Stop).Source
    $process = Start-Process -FilePath $shell -WorkingDirectory $ApiRoot -Credential $credential -ArgumentList @('-NoProfile','-NonInteractive','-File',$child,$ApiRoot,$outputRoot) -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "HOSTED_STANDARD_USER_LAUNCH_EXIT_$($process.ExitCode)" }
    $receipt = Get-Content -LiteralPath (Join-Path $outputRoot 'token.json') -Raw | ConvertFrom-Json
    if ($receipt.sid -ne $account.SID.Value -or $receipt.api_pass -ne $true -or $receipt.api_process_stopped -ne $true) {
        throw 'HOSTED_STANDARD_USER_RECEIPT_REJECTED'
    }
} finally {
    $password = $null
    $credential = $null
    try {
        if ($account) { Remove-LocalUser -SID $account.SID -ErrorAction Stop }
    } finally {
        if ($directoryCreated) { Remove-Item -LiteralPath $outputRoot -Recurse -Force -ErrorAction Stop }
    }
}
if ((Get-LocalUser -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $outputRoot)) {
    throw 'HOSTED_STANDARD_USER_CLEANUP_UNVERIFIED'
}
[pscustomobject]@{ standard_user_verified=$true; standard_user_cleanup=$true; api_pass=$true; api_process_stopped=$true }
