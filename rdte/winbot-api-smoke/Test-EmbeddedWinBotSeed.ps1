# Public diagnostic only. Run as an ordinary Windows test user on a disposable host.
# Never enables guest login, UAC changes, script-policy changes or desktop control.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SeedDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$Nonce,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$ManifestSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$PayloadSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$DrainSha256,
    [Parameter(Mandatory=$false)][string]$EvidenceFile = ''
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

# This is a HOST-NATIVE diagnostic. The seed must be owned and read-only to
# other principals: checks of mutable paths cannot prove immutable code.
# Never use this script as a guest launcher or a desktop-consent issuer.
$baseScratch = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$baseScratch = [IO.Path]::GetFullPath($baseScratch)
if ($EvidenceFile) {
    if (-not [IO.Path]::IsPathRooted($EvidenceFile)) { throw 'EVIDENCE_PATH_NOT_ABSOLUTE' }
    # Opt-in sanitized evidence persists OUTSIDE the deleted working directory
    # and must not overwrite any existing operator artifact.
    $expectedParent = Split-Path -Path ([IO.Path]::GetFullPath($EvidenceFile)) -Parent
    if ($expectedParent -cne $baseScratch -or
        [IO.Path]::GetExtension($EvidenceFile) -cne '.json' -or
        (Test-Path -LiteralPath $EvidenceFile)) {
        throw 'EVIDENCE_FILE_NOT_RUN_OWNED'
    }
    $ownedTemp = Get-Item -LiteralPath $baseScratch -Force -ErrorAction Stop
    if (-not $ownedTemp.PSIsContainer -or
        (($ownedTemp.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'EVIDENCE_PARENT_NOT_OWNED'
    }
}
$scratch = Join-Path $baseScratch ('winbot-seed-smoke-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch -ErrorAction Stop | Out-Null
$validated = $false
$cleanupComplete = $false
$firstFailure = 'HOST_PROBE_NOT_STARTED'
$childExit = $null
$apiPass = $false
$drainPass = $false
$apiStopped = $false
try {
    $receiptPath = Join-Path $scratch 'receipt.json'
    $python = Join-Path $runtimeItem.FullName 'python.exe'
    $helper = Join-Path $runtimeItem.FullName 'portable_guest_receipt.py'
    $api = Join-Path $seed.FullName 'winbot-api.zip'
    $drain = Join-Path $seed.FullName 'winbot-job-drain.test.exe'
    # Recheck the executable and script immediately before invocation.
    Assert-ExactHash $python $manifest.files.'runtime/python.exe'
    Assert-ExactHash $helper $manifest.files.'runtime/portable_guest_receipt.py'
    & $python $helper $api $PayloadSha256 $drain $DrainSha256 $Nonce $receiptPath | Out-Null
    $childExit = [int]$LASTEXITCODE

    if (-not (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
        $firstFailure = 'HELPER_RECEIPT_MISSING'
    } else {
        $receiptItem = Get-Item -LiteralPath $receiptPath -Force -ErrorAction Stop
        if ((($receiptItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
            $receiptItem.Length -le 0 -or $receiptItem.Length -gt 4096) {
            $firstFailure = 'HELPER_RECEIPT_UNSAFE'
        } else {
            $receipt = Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 -ErrorAction Stop |
                ConvertFrom-Json -ErrorAction Stop
            $receiptKeys = @($receipt.PSObject.Properties.Name)
            $expectedReceiptKeys = @('schema','nonce','payload_sha256','drain_sha256',
                'windows_guest_api_pass','api_process_stopped','job_drain_pass',
                'desktop_control_accepted','provider_accepted','first_failure')
            if ($receiptKeys.Count -ne $expectedReceiptKeys.Count -or
                @($receiptKeys | Where-Object { $expectedReceiptKeys -cnotcontains $_ }).Count -gt 0 -or
                $receipt.schema -cne 'winbot-portable-guest/v1' -or
                $receipt.nonce -cne $Nonce -or $receipt.payload_sha256 -cne $PayloadSha256 -or
                $receipt.drain_sha256 -cne $DrainSha256 -or
                $receipt.desktop_control_accepted -isnot [bool] -or
                $receipt.desktop_control_accepted -ne $false -or
                $receipt.provider_accepted -isnot [bool] -or
                $receipt.provider_accepted -ne $false -or
                $receipt.windows_guest_api_pass -isnot [bool] -or
                $receipt.api_process_stopped -isnot [bool] -or
                $receipt.job_drain_pass -isnot [bool]) {
                $firstFailure = 'HELPER_RECEIPT_UNTRUSTED'
            } else {
                $apiPass = $receipt.windows_guest_api_pass
                $apiStopped = $receipt.api_process_stopped
                $drainPass = $receipt.job_drain_pass
                if ($receipt.first_failure -is [string] -and
                    $receipt.first_failure -cmatch '^[A-Z0-9_]{1,96}$') {
                    $firstFailure = [string]$receipt.first_failure
                } elseif ($receipt.first_failure -ne $null) {
                    $firstFailure = 'HELPER_FAILURE_CODE_UNTRUSTED'
                } elseif ($childExit -ne 0) {
                    $firstFailure = 'HELPER_EXIT_NONZERO'
                } elseif (-not $apiPass -or -not $apiStopped -or -not $drainPass) {
                    $firstFailure = 'HELPER_INCOMPLETE_DIAGNOSTICS'
                } else {
                    $firstFailure = $null
                    $validated = $true
                }
            }
        }
    }
} catch {
    # Errors are summarized, never print arbitrary child output, environment,
    # path, identifier, credential or an exception's potentially sensitive text.
    if ($firstFailure -eq 'HOST_PROBE_NOT_STARTED') {
        $firstFailure = 'HOST_DIAGNOSTIC_EXCEPTION'
    } elseif ($firstFailure -eq $null) {
        $firstFailure = 'HOST_POST_PROBE_EXCEPTION'
    }
} finally {
    try {
        Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop
        $cleanupComplete = -not (Test-Path -LiteralPath $scratch)
    } catch {
        $cleanupComplete = $false
    }
}
if (-not $cleanupComplete) { $validated = $false; $firstFailure = 'HOST_SCRATCH_CLEANUP_UNVERIFIED' }
$classification = if ($validated -and $cleanupComplete) { 'HOST_NATIVE_DIAGNOSTICS_ONLY' } else { 'HOST_NATIVE_DENIED' }
$summary = [ordered]@{
    schema = 'winbot-embedded-host-diagnostics/v1'
    classification = $classification
    nonce = $Nonce
    manifest_sha256 = $ManifestSha256
    payload_sha256 = $PayloadSha256
    drain_sha256 = $DrainSha256
    child_exit_code = $childExit
    api_pass = [bool]$apiPass
    api_stopped = [bool]$apiStopped
    job_drain_pass = [bool]$drainPass
    cleanup_complete = [bool]$cleanupComplete
    first_failure = $firstFailure
    guest_executed = $false
    desktop_control_accepted = $false
    provider_accepted = $false
}
$summaryJson = $summary | ConvertTo-Json -Depth 3 -Compress
if ($EvidenceFile) {
    # No overwrite or shared mutable evidence path: sanitized result survives
    # even when the actual probe failed; caller owns subsequent artifact upload.
    $stream = [IO.File]::Open($EvidenceFile, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
        try {
            $writer.WriteLine($summaryJson)
            $writer.Flush()
        } finally {
            $writer.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}
Write-Output $summaryJson
if (-not $validated -or -not $cleanupComplete) {
    throw 'HOST_NATIVE_DIAGNOSTICS_NOT_ACCEPTED'
}
Write-Output 'WINBOT_EMBEDDED_RUNTIME_WINDOWS_HOST_PASS_NOT_GUEST'
)][string]$DrainSha256,
    [Parameter(Mandatory=$false)][string]$EvidenceFile = ''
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

# This is a HOST-NATIVE diagnostic. The seed must be owned and read-only to
# other principals: checks of mutable paths cannot prove immutable code.
# Never use this script as a guest launcher or a desktop-consent issuer.
$baseScratch = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$baseScratch = [IO.Path]::GetFullPath($baseScratch)
if ($EvidenceFile) {
    if (-not [IO.Path]::IsPathRooted($EvidenceFile)) { throw 'EVIDENCE_PATH_NOT_ABSOLUTE' }
    # Opt-in sanitized evidence persists OUTSIDE the deleted working directory
    # and must not overwrite any existing operator artifact.
    $expectedParent = Split-Path -Path ([IO.Path]::GetFullPath($EvidenceFile)) -Parent
    if ($expectedParent -cne $baseScratch -or
        [IO.Path]::GetExtension($EvidenceFile) -cne '.json' -or
        (Test-Path -LiteralPath $EvidenceFile)) {
        throw 'EVIDENCE_FILE_NOT_RUN_OWNED'
    }
    $ownedTemp = Get-Item -LiteralPath $baseScratch -Force -ErrorAction Stop
    if (-not $ownedTemp.PSIsContainer -or
        (($ownedTemp.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'EVIDENCE_PARENT_NOT_OWNED'
    }
}
$scratch = Join-Path $baseScratch ('winbot-seed-smoke-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch -ErrorAction Stop | Out-Null
$validated = $false
$cleanupComplete = $false
$firstFailure = 'HOST_PROBE_NOT_STARTED'
$childExit = $null
$apiPass = $false
$drainPass = $false
$apiStopped = $false
try {
    $receiptPath = Join-Path $scratch 'receipt.json'
    $python = Join-Path $runtimeItem.FullName 'python.exe'
    $helper = Join-Path $runtimeItem.FullName 'portable_guest_receipt.py'
    $api = Join-Path $seed.FullName 'winbot-api.zip'
    $drain = Join-Path $seed.FullName 'winbot-job-drain.test.exe'
    # Recheck the executable and script immediately before invocation.
    Assert-ExactHash $python $manifest.files.'runtime/python.exe'
    Assert-ExactHash $helper $manifest.files.'runtime/portable_guest_receipt.py'
    & $python $helper $api $PayloadSha256 $drain $DrainSha256 $Nonce $receiptPath | Out-Null
    $childExit = [int]$LASTEXITCODE

    if (-not (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
        $firstFailure = 'HELPER_RECEIPT_MISSING'
    } else {
        $receiptItem = Get-Item -LiteralPath $receiptPath -Force -ErrorAction Stop
        if ((($receiptItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or
            $receiptItem.Length -le 0 -or $receiptItem.Length -gt 4096) {
            $firstFailure = 'HELPER_RECEIPT_UNSAFE'
        } else {
            $receipt = Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 -ErrorAction Stop |
                ConvertFrom-Json -ErrorAction Stop
            $receiptKeys = @($receipt.PSObject.Properties.Name)
            $expectedReceiptKeys = @('schema','nonce','payload_sha256','drain_sha256',
                'windows_guest_api_pass','api_process_stopped','job_drain_pass',
                'desktop_control_accepted','provider_accepted','first_failure')
            if ($receiptKeys.Count -ne $expectedReceiptKeys.Count -or
                @($receiptKeys | Where-Object { $expectedReceiptKeys -cnotcontains $_ }).Count -gt 0 -or
                $receipt.schema -cne 'winbot-portable-guest/v1' -or
                $receipt.nonce -cne $Nonce -or $receipt.payload_sha256 -cne $PayloadSha256 -or
                $receipt.drain_sha256 -cne $DrainSha256 -or
                $receipt.desktop_control_accepted -isnot [bool] -or
                $receipt.desktop_control_accepted -ne $false -or
                $receipt.provider_accepted -isnot [bool] -or
                $receipt.provider_accepted -ne $false -or
                $receipt.windows_guest_api_pass -isnot [bool] -or
                $receipt.api_process_stopped -isnot [bool] -or
                $receipt.job_drain_pass -isnot [bool]) {
                $firstFailure = 'HELPER_RECEIPT_UNTRUSTED'
            } else {
                $apiPass = $receipt.windows_guest_api_pass
                $apiStopped = $receipt.api_process_stopped
                $drainPass = $receipt.job_drain_pass
                if ($receipt.first_failure -is [string] -and
                    $receipt.first_failure -cmatch '^[A-Z0-9_]{1,96}$') {
                    $firstFailure = [string]$receipt.first_failure
                } elseif ($receipt.first_failure -ne $null) {
                    $firstFailure = 'HELPER_FAILURE_CODE_UNTRUSTED'
                } elseif ($childExit -ne 0) {
                    $firstFailure = 'HELPER_EXIT_NONZERO'
                } elseif (-not $apiPass -or -not $apiStopped -or -not $drainPass) {
                    $firstFailure = 'HELPER_INCOMPLETE_DIAGNOSTICS'
                } else {
                    $firstFailure = $null
                    $validated = $true
                }
            }
        }
    }
} catch {
    # Errors are summarized, never print arbitrary child output, environment,
    # path, identifier, credential or an exception's potentially sensitive text.
    if ($firstFailure -eq 'HOST_PROBE_NOT_STARTED') {
        $firstFailure = 'HOST_DIAGNOSTIC_EXCEPTION'
    } elseif ($firstFailure -eq $null) {
        $firstFailure = 'HOST_POST_PROBE_EXCEPTION'
    }
} finally {
    try {
        Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop
        $cleanupComplete = -not (Test-Path -LiteralPath $scratch)
    } catch {
        $cleanupComplete = $false
    }
}
if (-not $cleanupComplete) { $validated = $false; $firstFailure = 'HOST_SCRATCH_CLEANUP_UNVERIFIED' }
$classification = if ($validated -and $cleanupComplete) { 'HOST_NATIVE_DIAGNOSTICS_ONLY' } else { 'HOST_NATIVE_DENIED' }
$summary = [ordered]@{
    schema = 'winbot-embedded-host-diagnostics/v1'
    classification = $classification
    nonce = $Nonce
    manifest_sha256 = $ManifestSha256
    payload_sha256 = $PayloadSha256
    drain_sha256 = $DrainSha256
    child_exit_code = $childExit
    api_pass = [bool]$apiPass
    api_stopped = [bool]$apiStopped
    job_drain_pass = [bool]$drainPass
    cleanup_complete = [bool]$cleanupComplete
    first_failure = $firstFailure
    guest_executed = $false
    desktop_control_accepted = $false
    provider_accepted = $false
}
$summaryJson = $summary | ConvertTo-Json -Depth 3 -Compress
if ($EvidenceFile) {
    # No overwrite or shared mutable evidence path: sanitized result survives
    # even when the actual probe failed; caller owns subsequent artifact upload.
    $stream = [IO.File]::Open($EvidenceFile, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
        try {
            $writer.WriteLine($summaryJson)
            $writer.Flush()
        } finally {
            $writer.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}
Write-Output $summaryJson
if (-not $validated -or -not $cleanupComplete) {
    throw 'HOST_NATIVE_DIAGNOSTICS_NOT_ACCEPTED'
}
Write-Output 'WINBOT_EMBEDDED_RUNTIME_WINDOWS_HOST_PASS_NOT_GUEST'
