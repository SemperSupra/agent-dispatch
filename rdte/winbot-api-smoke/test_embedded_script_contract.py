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
        self.assertIn('if ($LASTEXITCODE -ne 0)', s)
        self.assertIn('$receipt.job_drain_pass -ne $true', s)
        self.assertIn('$receipt.job_drain_pass -isnot [bool]', s)
        self.assertLess(s.index("if (Test-Path -LiteralPath $scratch)"), s.index("if ($validated) { Write-Output"))
        self.assertIn('$receipt.provider_accepted -ne $false', s)
        self.assertNotIn('CONTROL_PLUS_PROVIDER_ACCEPTED', s)

if __name__ == '__main__':
    unittest.main()
