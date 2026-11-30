from pathlib import Path
import re
import unittest

SCRIPT = Path(__file__).with_name('Test-EmbeddedWinBotSeed.ps1')

class WindowsHostScriptContract(unittest.TestCase):
    def test_script_is_static_diagnostic_only(self):
        s = SCRIPT.read_text()
        for token in ('[CmdletBinding()]', 'Set-StrictMode', 'ManifestSha256',
                      'PayloadSha256', 'DrainSha256', 'Get-FileHash',
                      'winbot-portable-guest/v1',
                      'WINBOT_EMBEDDED_RUNTIME_WINDOWS_HOST_PASS_NOT_GUEST',
                      'winbot-seed-smoke-', 'finally {', 'SEED_FILE_CENSUS_MISMATCH'):
            self.assertIn(token, s)
        for forbidden in ('Set-ExecutionPolicy ', 'reg add ', 'winrm quickconfig',
                          'Invoke-Expression ', 'irm ', 'iex ', 'Start-VM ',
                          'Remove-VM ', 'New-VM ', 'Enable-PSRemoting ',
                          'Install-Package ', 'Invoke-WebRequest ', 'Set-MpPreference ',
                          'Get-Credential ', 'DownloadFile(', 'Set-ItemProperty '):
            self.assertNotIn(forbidden, s)

    def test_exact_embedded_interpreter_not_system_python(self):
        s = SCRIPT.read_text()
        self.assertRegex(s, r"\$python = Join-Path \$runtimeItem.FullName 'python\.exe'")
        self.assertRegex(s, r'& \$python \$helper \$api \$PayloadSha256 \$drain \$DrainSha256 \$Nonce \$receiptPath')
        self.assertNotIn('py -3.12', s)
        self.assertNotIn('python -m', s)

    def test_no_promotion_without_actual_receipt(self):
        s = SCRIPT.read_text()
        self.assertIn('$childExit = [int]$LASTEXITCODE', s)
        self.assertIn('$receipt.job_drain_pass -isnot [bool]', s)
        self.assertIn('$receipt.provider_accepted -ne $false', s)
        self.assertIn('$receipt.first_failure -cmatch', s)
        self.assertIn("'HOST_NATIVE_DIAGNOSTICS_ONLY'", s)
        self.assertIn("'HOST_NATIVE_DENIED'", s)
        self.assertIn('guest_executed = $false', s)
        self.assertNotIn('CONTROL_PLUS_PROVIDER_ACCEPTED', s)
        self.assertLess(s.index('$receiptItem = Get-Item'),
                        s.index('elseif ($childExit -ne 0)'))
        self.assertLess(s.index('if (-not $cleanupComplete)'),
                        s.index('Write-Output $summaryJson'))
        self.assertLess(s.index('Write-Output $summaryJson'),
                        s.index("throw 'HOST_NATIVE_DIAGNOSTICS_NOT_ACCEPTED'"))
        self.assertLess(s.index("throw 'HOST_NATIVE_DIAGNOSTICS_NOT_ACCEPTED'"),
                        s.index("'WINBOT_EMBEDDED_RUNTIME_WINDOWS_HOST_PASS_NOT_GUEST'"))

    def test_failure_receipt_is_sanitized_and_survives_scratch_cleanup(self):
        s = SCRIPT.read_text()
        self.assertIn("if ($EvidenceFile)", s)
        self.assertIn("'EVIDENCE_PATH_NOT_ABSOLUTE'", s)
        self.assertIn('[IO.FileMode]::CreateNew', s)
        self.assertIn("'winbot-embedded-host-diagnostics/v1'", s)
        self.assertIn("first_failure = $firstFailure", s)
        self.assertIn("cleanup_complete = [bool]$cleanupComplete", s)
        self.assertIn("'HELPER_RECEIPT_UNTRUSTED'", s)
        self.assertIn("'HOST_SCRATCH_CLEANUP_UNVERIFIED'", s)
        self.assertIn("$receipt.first_failure -cmatch '^[A-Z0-9_]{1,96}$'", s)
        self.assertNotIn('Write-Output $_', s)
        self.assertNotIn('$_.Exception.Message', s)


    def test_complete_powershell_parameter_declaration(self):
        s = SCRIPT.read_text()
        self.assertIn("[ValidatePattern('^[0-9a-f]{64}$')][string]$DrainSha256,", s)
        self.assertIn("[Parameter(Mandatory=$false)][string]$EvidenceFile = ''", s)
        self.assertIn(")\n$ErrorActionPreference = 'Stop'\nSet-StrictMode -Version Latest", s)
        self.assertEqual(s.count("[CmdletBinding()]"), 1)
        self.assertLess(s.index("[string]$DrainSha256,"), s.index("function Assert-ExactHash"))


    def test_single_complete_host_script_with_no_duplicate_suffix(self):
        s = SCRIPT.read_text()
        marker = "Write-Output 'WINBOT_EMBEDDED_RUNTIME_WINDOWS_HOST_PASS_NOT_GUEST'"
        self.assertEqual(s.count(marker), 1)
        self.assertEqual(s.count('function Assert-ExactHash {'), 1)
        self.assertEqual(s.count('Set-StrictMode -Version Latest'), 1)
        self.assertTrue(s.rstrip().endswith(marker))
        self.assertNotIn('\n)][string]$DrainSha256,', s)


    def test_cleanup_failure_preserves_primary_failure(self):
        source = SCRIPT.read_text()
        block = source.split("if (-not $cleanupComplete) {", 1)[1].split("}", 1)[0]
        self.assertIn("$validated = $false", block)
        self.assertIn("$cleanupFailure = 'HOST_SCRATCH_CLEANUP_UNVERIFIED'", block)
        self.assertNotIn("$firstFailure", block)
        self.assertIn("cleanup_failure = $cleanupFailure", source)


if __name__ == '__main__':
    unittest.main()
