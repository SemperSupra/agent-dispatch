# Public diagnostic only. Run as an ordinary Windows test user on a disposable host.
# Never enables guest login, UAC changes, script-policy changes or desktop control.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SeedDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$Nonce,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$ManifestSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$PayloadSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$DrainSha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-ExactHash {
    param([string]$FilePath, [string]$Expected)
    $item = Get-Item -LiteralPath $FilePath -Force -ErrorAction Stop
    if ($item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'UNSAFE_SEED_FILE'
    }
    $observed = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if ($observed -cne $Expected) { throw 'SEED_FILE_DIGEST_MISMATCH' }
}

if (-not [Environment]::OSVersion.Platform.ToString().StartsWith('Win')) { throw 'WINDOWS_HOST_REQUIRED' }
$seed = Get-Item -LiteralPath $SeedDirectory -Force -ErrorAction Stop
if (-not $seed.PSIsContainer -or (($seed.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
    throw 'UNSAFE_SEED_ROOT'
}
$runtime = Join-Path $seed.FullName 'runtime'
$runtimeItem = Get-Item -LiteralPath $runtime -Force -ErrorAction Stop
if (-not $runtimeItem.PSIsContainer -or (($runtimeItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
    throw 'UNSAFE_SEED_RUNTIME_DIRECTORY'
}

$expectedRoot = @('manifest.json','runtime','winbot-api.zip','winbot-job-drain.test.exe')
$observedRoot = @(Get-ChildItem -LiteralPath $seed.FullName -Force -ErrorAction Stop)
if ($observedRoot.Count -ne $expectedRoot.Count) { throw 'UNEXPECTED_SEED_ROOT_ENTRY' }
foreach ($entry in $observedRoot) {
    if ($expectedRoot -cnotcontains $entry.Name -or (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'UNEXPECTED_SEED_ROOT_ENTRY'
    }
}
$manifestPath = Join-Path $seed.FullName 'manifest.json'
Assert-ExactHash $manifestPath $ManifestSha256
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
$keys = @($manifest.PSObject.Properties.Name)
$expectedKeys = @('schema','classification','nonce','payload_sha256','drain_sha256',
    'files','desktop_control_accepted','provider_accepted')
if ($keys.Count -ne $expectedKeys.Count) { throw 'SEED_MANIFEST_SCHEMA_MISMATCH' }
foreach ($key in $keys) { if ($expectedKeys -cnotcontains $key) { throw 'SEED_MANIFEST_SCHEMA_MISMATCH' } }
if ($manifest.schema -cne 'winbot-public-diagnostic-seed/v1' -or
    $manifest.classification -cne 'DATA_ONLY_NOT_LAUNCH_AUTHORITY' -or
    $manifest.nonce -cne $Nonce -or
    $manifest.payload_sha256 -cne $PayloadSha256 -or
    $manifest.drain_sha256 -cne $DrainSha256 -or
    $manifest.provider_accepted -isnot [bool] -or $manifest.provider_accepted -ne $false -or
    $manifest.desktop_control_accepted -isnot [bool] -or $manifest.desktop_control_accepted -ne $false) {
    throw 'SEED_MANIFEST_IDENTITY_OR_AUTHORITY_MISMATCH'
}

$runtimeFiles = @(Get-ChildItem -LiteralPath $runtimeItem.FullName -Force -ErrorAction Stop)
$mandatory = @('python.exe','python312.dll','python312.zip','python312._pth',
    'portable_guest_receipt.py','payload_zip_contract.py')
foreach ($name in $mandatory) { if (@($runtimeFiles | Where-Object { $_.Name -ceq $name }).Count -ne 1) { throw 'SEED_RUNTIME_INCOMPLETE' } }
$allNames = @('winbot-api.zip','winbot-job-drain.test.exe')
$seenNames = @{}
foreach ($entry in $runtimeFiles) {
    if ($entry.PSIsContainer -or (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
        $entry.Name -cnotmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$' -or $entry.Name -match '[. ]$') {
        throw 'UNSAFE_RUNTIME_ENTRY'
    }
    $nameKey = $entry.Name.ToLowerInvariant()
    $device = $nameKey.Split('.')[0]
    if ($seenNames.ContainsKey($nameKey) -or
        @('con','prn','aux','nul','conin$','conout$') -contains $device -or
        $device -match '^(com|lpt)[1-9]$') { throw 'UNSAFE_WINDOWS_RUNTIME_NAME' }
    $seenNames[$nameKey] = $true
    $allNames += ('runtime/' + $entry.Name)
}
$manifestFiles = @($manifest.files.PSObject.Properties)
if ($manifestFiles.Count -ne $allNames.Count -or $manifestFiles.Count -gt 128) { throw 'SEED_FILE_CENSUS_MISMATCH' }
foreach ($member in $manifestFiles) {
    if ($allNames -cnotcontains $member.Name -or $member.Value -cnotmatch '^[0-9a-f]{64}$') {
        throw 'SEED_FILE_CENSUS_MISMATCH'
    }
    $localPath = Join-Path $seed.FullName ($member.Name.Replace('/', [IO.Path]::DirectorySeparatorChar))
    Assert-ExactHash $localPath $member.Value
}
Assert-ExactHash (Join-Path $seed.FullName 'winbot-api.zip') $PayloadSha256
Assert-ExactHash (Join-Path $seed.FullName 'winbot-job-drain.test.exe') $DrainSha256

# The only executable invoked is the exact embedded Python already bound by
# the independent manifest. Its script is the fixed public diagnostic helper.
$baseScratch = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$scratch = Join-Path $baseScratch ('winbot-seed-smoke-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch -ErrorAction Stop | Out-Null
$validated = $false
try {
    $receiptPath = Join-Path $scratch 'receipt.json'
    $python = Join-Path $runtimeItem.FullName 'python.exe'
    $helper = Join-Path $runtimeItem.FullName 'portable_guest_receipt.py'
    $api = Join-Path $seed.FullName 'winbot-api.zip'
    $drain = Join-Path $seed.FullName 'winbot-job-drain.test.exe'
    & $python $helper $api $PayloadSha256 $drain $DrainSha256 $Nonce $receiptPath
    if ($LASTEXITCODE -ne 0) { throw 'EMBEDDED_RUNTIME_PROBE_FAILED' }
    $receipt = Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($receipt.schema -cne 'winbot-portable-guest/v1' -or
        $receipt.nonce -cne $Nonce -or $receipt.payload_sha256 -cne $PayloadSha256 -or
        $receipt.drain_sha256 -cne $DrainSha256 -or $receipt.first_failure -ne $null -or
        $receipt.windows_guest_api_pass -isnot [bool] -or $receipt.windows_guest_api_pass -ne $true -or
        $receipt.api_process_stopped -isnot [bool] -or $receipt.api_process_stopped -ne $true -or
        $receipt.job_drain_pass -isnot [bool] -or $receipt.job_drain_pass -ne $true -or
        $receipt.desktop_control_accepted -isnot [bool] -or $receipt.desktop_control_accepted -ne $false -or
        $receipt.provider_accepted -isnot [bool] -or $receipt.provider_accepted -ne $false) {
        throw 'EMBEDDED_RUNTIME_RECEIPT_REJECTED'
    }
    $validated = $true
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $scratch) { throw 'SMOKE_SCRATCH_RESIDUE' }
}
if ($validated) { Write-Output 'WINBOT_EMBEDDED_RUNTIME_WINDOWS_HOST_PASS_NOT_GUEST' }
