# ======================================================================
#  Mesh Security Monitor - one-line installer
#  Use:  irm https://YOUR-HOST/install.ps1 | iex
#
#  Fill in the three values below, then host THIS file and
#  MeshSecurityMonitor.ps1 (for example in a public GitHub repository).
#
#  What it does: asks for administrator rights (UAC), downloads the program
#  straight into Program Files (a folder only administrators can write to),
#  checks its SHA-256 and starts it ONLY if the hash matches. A file that does
#  not match is deleted and nothing runs. Nothing is ever stored in %TEMP%.
# ======================================================================

# 1. Raw link of MeshSecurityMonitor.ps1 (must start with https://)
$MainUrl  = 'https://raw.githubusercontent.com/Mesh2324145/mesh-security-monitor/main/MeshSecurityMonitor.ps1'

# 2. SHA-256 of that file exactly as it is downloaded from the link above
#    (see the steps: Invoke-WebRequest the raw link, then Get-FileHash it)
$MainHash = 'E6CEFA47B137C6B124C93DDEBF232353F7E47D9FBA0F118B8576F3A4EBE53003'

# 3. Raw link of this install.ps1 itself (used to re-run it as administrator)
$SelfUrl  = 'https://raw.githubusercontent.com/Mesh2324145/mesh-security-monitor/main/install.ps1'

# ----------------------------------------------------------------------
# ---- banner ----
$banner = @'
   __  __  ______   _____  _    _
  |  \/  ||  ____| / ____|| |  | |
  | \  / || |__   | (___  | |__| |
  | |\/| ||  __|   \___ \ |  __  |
  | |  | || |____  ____) || |  | |
  |_|  |_||______||_____/ |_|  |_|
'@
Write-Host $banner -ForegroundColor Cyan
Write-Host '  ==== Mesh Security Monitor ====' -ForegroundColor White
Write-Host '  ===== Installer =====' -ForegroundColor DarkGray
Write-Host ''

$ErrorActionPreference = 'Stop'
$ok = ($MainUrl -match '^https://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]+$') -and
      ($SelfUrl -match '^https://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]+$') -and
      ($MainHash -match '^[A-Fa-f0-9]{64}$')
if (-not $ok) {
    Write-Host 'install.ps1 is not set up yet: fill in $MainUrl, $MainHash and $SelfUrl.' -ForegroundColor Yellow
}
else {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        # Not elevated. Open an EMPTY administrator PowerShell window (you will see the
        # UAC prompt) and put the install command on the clipboard: paste it there.
        # No script text or download command is passed on a command line on purpose,
        # because security products treat that pattern as a malware download trick.
        $cmd = ("irm '{0}' | iex" -f $SelfUrl)
        $copied = $false
        try { Set-Clipboard -Value $cmd; $copied = $true } catch {}
        Write-Host 'Administrator rights are needed to install into Program Files.' -ForegroundColor Yellow
        try {
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ErrorAction Stop
            if ($copied) {
                Write-Host 'An administrator PowerShell window was opened. Paste (Ctrl+V) and press Enter there.' -ForegroundColor Cyan
            } else {
                Write-Host 'An administrator PowerShell window was opened. Run this command there:' -ForegroundColor Cyan
                Write-Host $cmd
            }
        }
        catch {
            Write-Host 'The administrator window was not opened (UAC was declined or blocked).' -ForegroundColor Red
            Write-Host 'Open PowerShell with "Run as administrator" yourself and run:'
            Write-Host $cmd
        }
    }
    else {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $dir = Join-Path $env:ProgramFiles 'MeshSecurityMonitor'
            if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
            $dst = Join-Path $dir 'MeshSecurityMonitor.ps1'
            $tmp = Join-Path $dir ('download_' + [System.IO.Path]::GetRandomFileName() + '.tmp')
            Invoke-WebRequest -Uri $MainUrl -OutFile $tmp -UseBasicParsing
            $got = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash
            if ($got -ne $MainHash.ToUpperInvariant()) {
                Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
                Write-Host 'The downloaded file does NOT match the expected SHA-256. Nothing was installed.' -ForegroundColor Red
                Write-Host ('Expected: ' + $MainHash.ToUpperInvariant())
                Write-Host ('Got     : ' + $got)
                Read-Host 'Press Enter to close'
            }
            else {
                Move-Item -LiteralPath $tmp -Destination $dst -Force
                Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', ('"' + $dst + '"'), '-Detached')
                Write-Host 'Mesh Security Monitor was installed and started (look for its tray icon).' -ForegroundColor Green
            }
        }
        catch {
            Write-Host ('Install failed: ' + $_.Exception.Message) -ForegroundColor Red
            Read-Host 'Press Enter to close'
        }
    }
}
