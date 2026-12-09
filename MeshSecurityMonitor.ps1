# ======================================================================
#  MESH SECURITY MONITOR  v1.7
#  WPF desktop app written in PowerShell - dark cybersecurity theme.
#
#  Manual + automatic monitoring. Nothing is stopped, blocked, moved or
#  deleted unless YOU press the button. Safe protection is off by default.
#
#  Run: right-click this file > "Run with PowerShell" and accept UAC.
#  The app always continues in a hidden background copy, so closing the
#  PowerShell window does not stop it. Settings > "Start with Windows"
#  makes it start in the system tray at every sign-in.
#  If scripts are blocked:
#     powershell -ExecutionPolicy Bypass -STA -File .\MeshSecurityMonitor.ps1
#
#  Detection is heuristic (names, ports, folders, signatures). It can raise
#  false alarms and is NOT a replacement for an antivirus.
#
#  v1.1 additions: Defender-exclusion watch, accounts/admins watch, Remote
#  Desktop watch, failed sign-in watch, SHA-256 trust, quiet mode while a
#  full-screen app runs, system tray icon, Settings page, alerts trend chart
#  and automatic log size limit.
#
#  v1.7 changes: real-time protection. New programs and scripts in Downloads and
#  on the Desktop, and everything on a newly plugged-in USB drive, are checked
#  before you run them. Every new process is checked the moment it starts (WMI
#  event), so short-lived programs are not missed. Hidden ransomware canary files
#  in Documents, Desktop and Pictures raise a HIGH alert if they change. Optional
#  known-malware hash list (abuse.ch, needs your own free Auth-Key; off by default).
#  Nothing is stopped, deleted or blocked unless you press the button.
#
#  v1.6.1 changes: fewer false alarms. The hidden-process checks now report only
#  what is still seen in the NEXT scan, skip a scan when WMI answered with an
#  incomplete process list, and the identity check ignores the \\?\ path prefix.
#
#  v1.6 changes: new checks for Windows services in user folders, Winlogon /
#  IFEO / AppInit persistence, Windows Defender detections and health (Tamper
#  Protection, old definitions, cloud protection), firewall or UAC switched off,
#  and cleared event logs. All read-only; fixes only on button press.
#
#  v1.5 changes: automatic scans pause while a full-screen app (a game) is
#  running and the monitor runs at below-normal priority, so it does not
#  compete with games; new "Trust all" button on the Findings page.
#
#  v1.4 changes: command-line checks decode -EncodedCommand and no longer
#  treat a hidden window on its own as suspicious; the process cross-view
#  checks re-verify before they report; certificate checks ask the
#  certificate chain itself (works on any Windows language) and add
#  new-certificate / publisher-name checks; known-bad SHA-256 list
#  (badhashes.txt), script-content scan and a "Scan with Defender" button;
#  the starting-baseline review stays on the list until you accept it; the
#  one-line install now downloads and verifies the file as administrator.
# ======================================================================

# ----------------------------------------------------------------------
#  1. ADMIN CHECK (relaunches itself elevated, console hidden)
# ----------------------------------------------------------------------
function Test-IsAdmin {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Raw-file URL of this script, used only when the script is launched with
# "irm <url> | iex" (no file on disk, so it cannot relaunch itself from a
# path). Set this to your own hosted copy, e.g. a GitHub raw link, before
# sharing a one-line install command. Leave blank to disable this fallback.
$script:SourceUrl = ''

# Required alongside SourceUrl. Pin the SHA-256 of the EXACT file you host,
# e.g.: (Get-FileHash .\MeshSecurityMonitor.ps1 -Algorithm SHA256).Hash
# Why this matters: this non-admin process downloads NOTHING. The elevated
# process downloads the file itself, checks it against this hash and stores
# it in Program Files, a folder only administrators can write to. No folder
# that ordinary programs can write to (such as %TEMP%) ever holds a file that
# is later run with admin rights. A file that does not match the hash is
# deleted and nothing runs.
$script:SourcePinnedHash = ''
$script:SelfPath  = $PSCommandPath

if (-not (Test-IsAdmin)) {
    $relaunched = $false
    $targetPath = $PSCommandPath
    $stubB64 = $null
    if (-not $targetPath -and $script:SourceUrl -and $script:SourcePinnedHash) {
        $urlOk  = ($script:SourceUrl -match '^https://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]+$')
        $hashOk = ($script:SourcePinnedHash.Trim() -match '^[A-Fa-f0-9]{64}$')
        if ($urlOk -and $hashOk) {
            $stubTemplate = @'
$ErrorActionPreference = 'Stop'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $dir = Join-Path $env:ProgramFiles 'MeshSecurityMonitor'
    if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $dst = Join-Path $dir 'MeshSecurityMonitor.ps1'
    $tmp = Join-Path $dir ('download_' + [System.IO.Path]::GetRandomFileName() + '.tmp')
    Invoke-WebRequest -Uri '__URL__' -OutFile $tmp -UseBasicParsing
    $got = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash
    if ($got -ne '__HASH__') {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        exit 1
    }
    Move-Item -LiteralPath $tmp -Destination $dst -Force
    Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', ('"' + $dst + '"'), '-Detached')
} catch {
    exit 1
}
'@
            $stubText = $stubTemplate.Replace('__URL__', $script:SourceUrl).Replace('__HASH__', $script:SourcePinnedHash.Trim().ToUpperInvariant())
            $stubB64  = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($stubText))
        }
    }
    if ($targetPath) {
        try {
            $relaunchArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', ('"{0}"' -f $targetPath), '-Detached')
            Start-Process -FilePath 'powershell.exe' -ArgumentList $relaunchArgs -Verb RunAs -ErrorAction Stop
            $relaunched = $true
        } catch {
            $relaunched = $false
        }
    } elseif ($stubB64) {
        try {
            Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-EncodedCommand', $stubB64) -Verb RunAs -ErrorAction Stop
            $relaunched = $true
        } catch {
            $relaunched = $false
        }
    }
    if (-not $relaunched) {
        try {
            Add-Type -AssemblyName PresentationFramework
            [void][System.Windows.MessageBox]::Show('Mesh Security Monitor needs Administrator rights. Open PowerShell with "Run as administrator" and run the script again.', 'Mesh Security Monitor', [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Warning)
        } catch {
            Write-Host 'Administrator rights are required.'
        }
    }
    exit
}

# WPF needs a single-threaded apartment. If started in MTA mode, relaunch as STA.
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
    if ($PSCommandPath) {
        try {
            $staArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', ('"{0}"' -f $PSCommandPath), '-Detached')
            Start-Process -FilePath 'powershell.exe' -ArgumentList $staArgs -ErrorAction Stop
            exit
        } catch {}
    }
}

# Started from a visible console (for example an admin PowerShell window)?
# Hand over to a hidden copy and exit, so closing that window never stops the monitor.
if ($PSCommandPath -and ($args -notcontains '-Detached')) {
    try {
        $detArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', ('"{0}"' -f $PSCommandPath), '-Detached')
        Start-Process -FilePath 'powershell.exe' -ArgumentList $detArgs -WindowStyle Hidden -ErrorAction Stop
        exit
    } catch {}
}

# ----------------------------------------------------------------------
#  2. CORE: detection engine.
#     Defined as a scriptblock so the SAME code runs in a background
#     runspace (scans never freeze the window) and in the UI thread.
# ----------------------------------------------------------------------
$script:CoreScript = {
    $script:CpuThreshold = 70

    # Flagged when the process name CONTAINS one of these (long names only)
    $script:MalwareContains = @(
        'mimikatz', 'meterpreter', 'cobaltstrike', 'powersploit', 'nishang', 'lazagne',
        'keylogger', 'njrat', 'darkcomet', 'nanocore', 'asyncrat', 'quasarrat', 'remcos',
        'xtremerat', 'blackshades', 'cybergate', 'bifrost', 'gh0st', 'wannacry', 'wannacrypt',
        'cryptolocker', 'netbus', 'subseven', 'metasploit', 'sharphound', 'bloodhound',
        'crackmapexec', 'rubeus'
    )
    # Flagged only on an EXACT name match (short names would cause false alarms)
    $script:MalwareExact = @(
        'nc', 'nc64', 'ncat', 'netcat', 'pwdump', 'fgdump', 'wce', 'gsecdump', 'lsadump',
        'procdump', 'procdump64', 'psexec', 'psexec64', 'psexesvc', 'beacon', 'sliver',
        'havoc', 'zeus', 'locky', 'cerber', 'petya', 'revil', 'conti', 'ryuk', 'sodinokibi'
    )
    # Ports commonly used by backdoors / RATs / C2 / miners
    $script:BackdoorPorts = @(
        1234, 1337, 2222, 3333, 4444, 4445, 4899, 5555, 6666, 6667, 7777, 8888,
        9001, 9002, 9999, 12345, 31337, 31338, 54321, 65535
    )
    # Remote ports considered normal for outbound traffic
    $script:CommonPorts = @(20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 3389, 5222, 5223, 5228, 8080, 8443)

    $script:OfficeChildren = @('cmd', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'regsvr32', 'rundll32')
    $script:ScriptHostKids = @('cmd', 'powershell', 'pwsh', 'mshta', 'regsvr32', 'certutil', 'bitsadmin')
    $script:ParentChildRules = @{
        'winword'  = $script:OfficeChildren
        'excel'    = $script:OfficeChildren
        'powerpnt' = $script:OfficeChildren
        'outlook'  = $script:OfficeChildren
        'acrord32' = $script:OfficeChildren
        'acrobat'  = $script:OfficeChildren
        'wscript'  = $script:ScriptHostKids
        'cscript'  = $script:ScriptHostKids
        'mshta'    = $script:ScriptHostKids
    }
    $script:ScriptHosts = @('powershell', 'pwsh', 'cmd', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32')
    $script:StartupExts = @('.exe', '.com', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta')
    $script:RecentExts  = @('.exe', '.dll', '.scr', '.com', '.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse',
                            '.wsf', '.wsh', '.hta', '.msi', '.msp', '.jar', '.lnk', '.cpl', '.sys', '.reg')
    $script:SevRank = @{ 'HIGH' = 0; 'MEDIUM' = 1; 'LOW' = 2 }

    # Command-line patterns. A hidden window or an encoded command ALONE is not in
    # this list on purpose: many legitimate tools use them. Encoded commands are
    # decoded and judged by what they say (see Get-EncodedCommandText).
    $script:StrongCmdPattern = '(?i)(frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|certutil.*-urlcache|bitsadmin.*/transfer|mshta\s+(https?|vbscript|javascript)|regsvr32.*/i:http)'
    $script:DecodedExtraPattern = '(?i)(net\.webclient|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|start-bitstransfer|virtualalloc|reflection\.assembly|amsiutils|add-mppreference[^\r\n]*-exclusion|set-mppreference[^\r\n]*-disable|-nop\b[^\r\n]*-w(indowstyle)?\s+hidden)'

    # Script-content rules: each hit adds its weight; total 2-4 = MEDIUM, 5+ = HIGH
    $script:ScriptExts = @('.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.bat', '.cmd')
    $script:ContentRules = @(
        @{ Weight = 2; Label = 'loads code straight into memory (Assembly.Load / VirtualAlloc / CreateThread)'; Rx = '(?i)(\[reflection\.assembly\]::load|virtualalloc|createthread|writeprocessmemory|getdelegateforfunctionpointer)' },
        @{ Weight = 2; Label = 'tries to bypass AMSI or script logging'; Rx = '(?i)(amsiutils|amsiinitfailed|etweventwrite|scriptblocklogging)' },
        @{ Weight = 2; Label = 'turns off Windows Defender or adds an exclusion'; Rx = '(?i)(set-mppreference[^\r\n]*-disable|add-mppreference[^\r\n]*-exclusion|disableantispyware|disablerealtimemonitoring)' },
        @{ Weight = 2; Label = 'deletes backups or event logs'; Rx = '(?i)(vssadmin[^\r\n]*delete[^\r\n]*shadows|wbadmin[^\r\n]*delete|wevtutil[^\r\n]*\scl\s|bcdedit[^\r\n]*recoveryenabled[^\r\n]*no)' },
        @{ Weight = 2; Label = 'password or credential theft keywords'; Rx = '(?i)(sekurlsa|mimikatz|comsvcs\.dll[^\r\n]*minidump|lsass[^\r\n]*dump)' },
        @{ Weight = 1; Label = 'downloads files or code from the internet'; Rx = '(?i)(downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|start-bitstransfer|msxml2\.xmlhttp|winhttp\.winhttprequest|certutil[^\r\n]*-urlcache|bitsadmin[^\r\n]*/transfer)' },
        @{ Weight = 1; Label = 'decodes Base64 text'; Rx = '(?i)(frombase64string|certutil[^\r\n]*-decode)' },
        @{ Weight = 1; Label = 'runs text as code (Invoke-Expression / eval)'; Rx = '(?i)(invoke-expression|\biex\b|\beval\s*\()' },
        @{ Weight = 1; Label = 'hides itself (hidden window / bypass policy)'; Rx = '(?i)(-windowstyle\s+hidden|-w\s+hidden|-executionpolicy\s+bypass|-ep\s+bypass)' },
        @{ Weight = 1; Label = 'sets up automatic start (Run key / scheduled task)'; Rx = '(?i)(currentversion\\run|schtasks[^\r\n]*/create|register-scheduledtask)' },
        @{ Weight = 1; Label = 'very long encoded blob'; Rx = '[A-Za-z0-9+/]{400,}={0,2}' }
    )

    # Known-good programs this monitor should never flag (exact process/file name,
    # case-insensitive, no extension). Add more names here if other legitimate
    # tools on your PC trigger false alarms.
    $script:TrustedNames = @('signalrgb', 'crashpad_handler', 'memreduct')

    $script:ScanCount   = 0
    $script:Threats     = New-Object 'System.Collections.Generic.List[object]'
    $script:SeenKeys    = New-Object 'System.Collections.Generic.HashSet[string]'
    $script:FlaggedPids = @{}
    $script:SigCache    = @{}
    $script:RevCache        = @{}
    $script:RevOfflineUntil = [datetime]::MinValue
    $script:CompanyCache    = @{}
    $script:ContentCache    = @{}
    $script:BadHashes       = $null
    $script:BadHashStamp    = ''
    $script:BadHashFile     = ''
    $script:SkipPaths       = @()
    $script:Procs       = @()
    $script:ByPid       = @{}
    $script:CpuPrev     = @{}
    $script:CpuPct      = @{}
    $script:LastSnap    = $null
    $script:TcpConns    = @()
    $script:UdpEnds     = @()
    $script:NetRows     = @()
    $script:StartupRows = @()
    $script:CoreTrust   = @{}
    $script:HashCache   = @{}
    $script:Baseline    = @{}
    $script:BaselineDirty = $false
    $script:BaselineFile  = ''
    $script:TwicePrev = New-Object 'System.Collections.Generic.HashSet[string]'
    $script:TwiceCur  = New-Object 'System.Collections.Generic.HashSet[string]'
    $script:WatchDone = New-Object 'System.Collections.Generic.HashSet[string]'
    $script:LogonThreshold = 5
    $script:On = @{ Defender = $true; Accounts = $true; Rdp = $true; Logons = $true }

    function Limit-Text {
        param([string]$Text, [int]$Max = 100)
        if ($null -eq $Text) { return '' }
        if ($Text.Length -le $Max) { return $Text }
        return ($Text.Substring(0, $Max - 3) + '...')
    }

    function ConvertTo-PlainPath {
        # "\\?\C:\x" and "C:\x" are the same file; strip the long-path prefix so
        # two Windows sources that spell a path differently are not called a mismatch.
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
        $t = $Path.Trim()
        if ($t.StartsWith('\\?\UNC\', [System.StringComparison]::OrdinalIgnoreCase)) { return ('\\' + $t.Substring(8)) }
        if ($t.StartsWith('\\?\', [System.StringComparison]::OrdinalIgnoreCase)) { return $t.Substring(4) }
        return $t
    }

    function Test-SeenTwice {
        # True only when the same observation was also made in the PREVIOUS scan.
        # Used for the "hidden process" checks so a one-off hiccup of WMI or of a
        # process that was just starting or ending is never reported.
        param([string]$Key)
        [void]$script:TwiceCur.Add($Key)
        return $script:TwicePrev.Contains($Key)
    }

    function Format-Size {
        param([double]$Bytes)
        if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
        if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
        if ($Bytes -ge 1KB) { return ('{0:N0} KB' -f ($Bytes / 1KB)) }
        return ('{0:N0} B' -f $Bytes)
    }

    function Get-ProcName {
        param($Proc)
        return [System.IO.Path]::GetFileNameWithoutExtension([string]$Proc.Name)
    }

    function Test-WindowsPath {
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
        $win = $env:SystemRoot.TrimEnd('\') + '\'
        $tmp = $win + 'Temp\'
        if ($Path.StartsWith($tmp, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
        return $Path.StartsWith($win, [System.StringComparison]::OrdinalIgnoreCase)
    }

    function Test-InRiskyDir {
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
        return ($Path -match '(?i)^[a-z]:\\(Users\\[^\\]+\\(AppData\\(Local|Roaming)|Downloads|Desktop)|Users\\Public|ProgramData|Windows\\Temp)(\\|$)')
    }

    function Test-CommandInRiskyDir {
        param([string]$Command)
        if ([string]::IsNullOrWhiteSpace($Command)) { return $false }
        return ($Command -match '(?i)[a-z]:\\(Users\\[^\\]+\\(AppData\\(Local|Roaming)|Downloads|Desktop)|Users\\Public|ProgramData|Windows\\Temp)\\')
    }

    function Get-EncodedCommandText {
        # Returns $null when the command line has no -EncodedCommand argument,
        # '' when it has one that cannot be decoded, otherwise the decoded text.
        param([string]$Command)
        if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
        $m = [regex]::Match($Command, '(?i)\s-e(?:c|nc[a-z]*)?\s+["'']?([A-Za-z0-9+/]{16,}={0,2})')
        if (-not $m.Success) { return $null }
        try {
            $bytes = [Convert]::FromBase64String($m.Groups[1].Value)
            $text = [System.Text.Encoding]::Unicode.GetString($bytes)
            if ($text.Length -gt 4000) { $text = $text.Substring(0, 4000) }
            return $text
        } catch {
            return ''
        }
    }

    function Test-SuspiciousCommand {
        # Used for startup entries and scheduled tasks. A hidden window alone is NOT
        # suspicious. An encoded command is decoded and judged by what it says.
        param([string]$Command)
        if ([string]::IsNullOrWhiteSpace($Command)) { return $false }
        if ($Command -match $script:StrongCmdPattern) { return $true }
        $decoded = Get-EncodedCommandText $Command
        if ($null -ne $decoded) {
            if ($decoded -eq '') { return $true }
            if (($decoded -match $script:StrongCmdPattern) -or ($decoded -match $script:DecodedExtraPattern)) { return $true }
        }
        return $false
    }

    function Get-LiveCommandRisk {
        # For RUNNING processes. Returns $null (nothing to report) or an object with
        # Severity, Reason and Decoded. Only a command that really downloads or runs
        # code from text is HIGH; an encoded command that decodes to something
        # harmless is only LOW, and a hidden window on its own is ignored.
        param([string]$Command, [string]$ExeName)
        if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
        if ($Command -match $script:StrongCmdPattern) {
            return [PSCustomObject]@{ Severity = 'HIGH'; Reason = 'The command line downloads or runs code from text'; Decoded = '' }
        }
        $decoded = Get-EncodedCommandText $Command
        if ($null -ne $decoded) {
            if ($decoded -eq '') {
                return [PSCustomObject]@{ Severity = 'MEDIUM'; Reason = 'Encoded command that could not be decoded'; Decoded = '' }
            }
            if (($decoded -match $script:StrongCmdPattern) -or ($decoded -match $script:DecodedExtraPattern)) {
                return [PSCustomObject]@{ Severity = 'HIGH'; Reason = 'Encoded command - the decoded text downloads or runs code'; Decoded = $decoded }
            }
            return [PSCustomObject]@{ Severity = 'LOW'; Reason = 'Encoded command - the decoded text looks harmless'; Decoded = $decoded }
        }
        if (($script:ScriptHosts -contains $ExeName.ToLowerInvariant()) -and ($Command -match '(?i)\s-w(indowstyle)?\s+hidden') -and (Test-CommandInRiskyDir $Command)) {
            return [PSCustomObject]@{ Severity = 'MEDIUM'; Reason = 'Hidden script host running a file from a user-writable folder'; Decoded = '' }
        }
        return $null
    }

    function Get-ExePathFromCommand {
        param([string]$Command)
        if ([string]::IsNullOrWhiteSpace($Command)) { return '' }
        $c = $Command.Trim()
        if ($c.StartsWith('"')) {
            $end = $c.IndexOf('"', 1)
            if ($end -gt 1) { return $c.Substring(1, $end - 1) }
            return $c.Trim('"')
        }
        if ($c -match '^(.+?\.(exe|bat|cmd|com|scr|vbs|js|ps1|hta|msi|dll))(\s|$)') { return $Matches[1] }
        $space = $c.IndexOf(' ')
        if ($space -gt 0) { return $c.Substring(0, $space) }
        return $c
    }

    function Test-CertRevoked {
        # Language-independent revocation check: asks the certificate chain itself
        # instead of looking for the word "revoked" in a (translated) Windows message.
        # Cached per certificate. If the revocation servers cannot be reached nothing
        # is cached and no further online checks are tried for 10 minutes, so an
        # offline PC never slows the scan down.
        param($Cert)
        if (-not $Cert) { return $false }
        $tp = [string]$Cert.Thumbprint
        if ($script:RevCache.ContainsKey($tp)) { return [bool]$script:RevCache[$tp] }
        if ((Get-Date) -lt $script:RevOfflineUntil) { return $false }
        $revoked = $false
        $unknown = $false
        $chain = $null
        try {
            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
            $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
            $chain.ChainPolicy.UrlRetrievalTimeout = New-TimeSpan -Seconds 5
            [void]$chain.Build($Cert)
            foreach ($st in $chain.ChainStatus) {
                $flags = [int]$st.Status
                if (($flags -band 0x4) -ne 0) { $revoked = $true }
                if (($flags -band 0x1000040) -ne 0) { $unknown = $true }
            }
        } catch {
            $unknown = $true
        } finally {
            if ($chain) { try { $chain.Dispose() } catch {} }
        }
        if ($revoked) { $script:RevCache[$tp] = $true; return $true }
        if ($unknown) { $script:RevOfflineUntil = (Get-Date).AddMinutes(10); return $false }
        $script:RevCache[$tp] = $false
        return $false
    }

    function Get-SigInfo {
        param([string]$Path)
        $result = [PSCustomObject]@{ Status = 'Unknown'; Signer = ''; Message = ''; Revoked = $false; NotBefore = $null }
        if ([string]::IsNullOrWhiteSpace($Path)) { return $result }
        $cacheKey = $Path.ToLowerInvariant()
        if ($script:SigCache.ContainsKey($cacheKey)) { return $script:SigCache[$cacheKey] }
        try {
            if (Test-Path -LiteralPath $Path -PathType Leaf) {
                $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
                $signer = ''
                if ($sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
                $msg = [string]$sig.StatusMessage
                # First signal: the word "revoked" in the status message (English Windows only).
                $revoked = ($msg -match '(?i)revok')
                $notBefore = $null
                if ($sig.SignerCertificate) {
                    $notBefore = $sig.SignerCertificate.NotBefore
                    # Second signal, language independent: ask the certificate chain itself.
                    # Windows' own files are skipped (Microsoft certificates, many files).
                    if ((-not $revoked) -and (-not (Test-WindowsPath $Path))) {
                        $revoked = Test-CertRevoked $sig.SignerCertificate
                    }
                }
                $result = [PSCustomObject]@{ Status = [string]$sig.Status; Signer = $signer; Message = $msg; Revoked = $revoked; NotBefore = $notBefore }
            }
        } catch {}
        $script:SigCache[$cacheKey] = $result
        return $result
    }

    function Test-IsUntrusted {
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
        if (Test-WindowsPath $Path) { return $false }
        $info = Get-SigInfo $Path
        if ($info.Revoked) { return $true }
        if ($info.Status -eq 'Valid' -or $info.Status -eq 'Unknown') { return $false }
        return $true
    }

    function Test-IsExternal {
        param([string]$Address)
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $false }
        if ([System.Net.IPAddress]::IsLoopback($ip)) { return $false }
        if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6Multicast) { return $false }
            if ($ip.Equals([System.Net.IPAddress]::IPv6Any)) { return $false }
            $v6 = $ip.GetAddressBytes()
            if (($v6[0] -band 0xFE) -eq 0xFC) { return $false }
            return $true
        }
        $b = $ip.GetAddressBytes()
        if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127) { return $false }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
        if ($b[0] -ge 224) { return $false }
        return $true
    }

    function Get-CommandVerdict {
        param([string]$Command, [string]$Exe)
        if (Test-SuspiciousCommand $Command) { return 'suspicious command line' }
        $exists = $false
        if ($Exe) { $exists = [bool](Test-Path -LiteralPath $Exe -PathType Leaf -ErrorAction SilentlyContinue) }
        if ($exists -and (Test-InRiskyDir $Exe) -and (Test-IsUntrusted $Exe)) {
            return 'unsigned program in a user-writable folder'
        }
        if ($Exe) {
            $exeName = [System.IO.Path]::GetFileNameWithoutExtension($Exe)
            if (($script:ScriptHosts -contains $exeName) -and (Test-CommandInRiskyDir $Command)) {
                return 'script host running a file from a user-writable folder'
            }
        }
        return ''
    }

    function Update-ProcessSnapshot {
        $now  = Get-Date
        $list = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
        $script:Procs  = $list
        $script:ByPid  = @{}
        $script:CpuPct = @{}
        $newCpu = @{}
        $elapsed = 0.0
        if ($script:LastSnap) { $elapsed = ($now - $script:LastSnap).TotalSeconds }
        $cores = [Math]::Max([Environment]::ProcessorCount, 1)
        foreach ($p in $list) {
            $id = [int]$p.ProcessId
            $script:ByPid[$id] = $p
            $cpuSec = ([double]$p.KernelModeTime + [double]$p.UserModeTime) / 10000000.0
            $newCpu[$id] = $cpuSec
            if ($elapsed -ge 5 -and $script:CpuPrev.ContainsKey($id)) {
                $delta = $cpuSec - [double]$script:CpuPrev[$id]
                if ($delta -lt 0) { $delta = 0 }
                $script:CpuPct[$id] = [Math]::Round(($delta / $elapsed / $cores) * 100, 1)
            }
        }
        $script:CpuPrev  = $newCpu
        $script:LastSnap = $now
    }

    function Get-ProcInfoById {
        param([int]$ProcId)
        $info = [PSCustomObject]@{ Name = 'unknown'; Path = '' }
        $p = $script:ByPid[$ProcId]
        if ($p) {
            $info.Name = Get-ProcName $p
            $info.Path = [string]$p.ExecutablePath
        }
        return $info
    }

    function Add-Threat {
        param([hashtable]$T)
        $category = [string]$T.Category
        $name     = [string]$T.Name
        $path     = [string]$T.Path
        $keyExtra = [string]$T.KeyExtra
        $procId   = 0
        if ($T.ContainsKey('ProcId') -and $T.ProcId) { $procId = [int]$T.ProcId }
        if ($name -and ($script:TrustedNames -contains $name.ToLowerInvariant())) { return }
        $key = ('{0}|{1}|{2}|{3}' -f $category, $name, $path, $keyExtra).ToLowerInvariant()
        $severity = [string]$T.Severity
        $title    = [string]$T.Title
        $detail   = [string]$T.Detail
        # Trust is tied to the file fingerprint (SHA-256). If a trusted file was replaced
        # by a different one, it is reported again as HIGH.
        if ($script:CoreTrust.ContainsKey($key)) {
            $wanted = [string]$script:CoreTrust[$key]
            if ([string]::IsNullOrEmpty($wanted)) { return }
            $have = Get-FileSha256 $path
            if ((-not $have) -or ($have -eq $wanted)) { return }
            $severity = 'HIGH'
            $title    = 'Trusted file CHANGED: ' + $title
            $detail   = 'The file no longer matches the fingerprint you trusted. ' + $detail
        }
        if (-not $script:SeenKeys.Add($key)) { return }
        if ($procId -gt 0) { $script:FlaggedPids[$procId] = $true }
        $script:Threats.Add([PSCustomObject]@{
            Severity = $severity
            Rank     = [int]$script:SevRank[$severity]
            Category = $category
            Title    = $title
            Name     = $name
            ProcId   = $procId
            Path     = $path
            Detail   = $detail
            Key      = $key
            Extra    = $T.Extra
            Time     = (Get-Date)
        })
    }

    # One call each for TCP and UDP; reused by the detectors and the Network page
    function Update-NetworkSnapshot {
        $script:TcpConns = @()
        $script:UdpEnds  = @()
        $script:NetRows  = @()
        try {
            $script:TcpConns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Established' -or $_.State -eq 'Listen' })
        } catch {}
        try {
            $script:UdpEnds = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue)
        } catch {}
        $rows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($c in $script:TcpConns) {
            try {
                $id = [int]$c.OwningProcess
                $info = Get-ProcInfoById $id
                $remote = ''
                $ext = ''
                if ($c.State -eq 'Established') {
                    $remote = ('{0}:{1}' -f $c.RemoteAddress, $c.RemotePort)
                    if (Test-IsExternal ([string]$c.RemoteAddress)) { $ext = 'Yes' }
                }
                $rows.Add([PSCustomObject]@{
                    Proto = 'TCP'; Name = $info.Name; ProcId = $id; Path = $info.Path
                    Local = ('{0}:{1}' -f $c.LocalAddress, $c.LocalPort)
                    Remote = $remote; State = [string]$c.State; External = $ext
                })
            } catch {}
        }
        $udpCount = 0
        foreach ($u in $script:UdpEnds) {
            if ($udpCount -ge 250) { break }
            try {
                $id = [int]$u.OwningProcess
                $info = Get-ProcInfoById $id
                $rows.Add([PSCustomObject]@{
                    Proto = 'UDP'; Name = $info.Name; ProcId = $id; Path = $info.Path
                    Local = ('{0}:{1}' -f $u.LocalAddress, $u.LocalPort)
                    Remote = ''; State = 'Bound'; External = ''
                })
                $udpCount++
            } catch {}
        }
        $script:NetRows = @($rows.ToArray() | Sort-Object Name)
    }

    # Startup Monitor data: Run keys, Startup folders, scheduled tasks
    function Update-StartupSnapshot {
        $rows = New-Object 'System.Collections.Generic.List[object]'
        try {
            $runKeys = @(
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            )
            foreach ($rk in $runKeys) {
                $key = Get-Item -LiteralPath $rk -ErrorAction SilentlyContinue
                if (-not $key) { continue }
                foreach ($valueName in $key.GetValueNames()) {
                    try {
                        if ([string]::IsNullOrEmpty($valueName)) { continue }
                        $value = [string]$key.GetValue($valueName)
                        if ([string]::IsNullOrWhiteSpace($value)) { continue }
                        $expanded = [Environment]::ExpandEnvironmentVariables($value)
                        $exe = Get-ExePathFromCommand $expanded
                        $verdict = Get-CommandVerdict $expanded $exe
                        $status = 'OK'
                        if ($verdict) { $status = 'Suspicious' }
                        $rows.Add([PSCustomObject]@{
                            Category = 'STARTUP'; Kind = 'Registry'; Name = $valueName
                            Command = $expanded; Path = $exe; Location = $rk
                            Verdict = $verdict; Status = $status
                            Extra = @{ Type = 'Reg'; Key = $rk; ValueName = $valueName; Value = $value }
                        })
                    } catch {}
                }
            }
            $startupDirs = @(
                (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
                (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
            )
            foreach ($d in $startupDirs) {
                if (-not (Test-Path -LiteralPath $d)) { continue }
                foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue)) {
                    try {
                        $verdict = ''
                        if ($script:StartupExts -contains $f.Extension.ToLowerInvariant()) {
                            $verdict = 'program or script placed in a Startup folder'
                        }
                        $status = 'OK'
                        if ($verdict) { $status = 'Suspicious' }
                        $rows.Add([PSCustomObject]@{
                            Category = 'STARTUP'; Kind = 'Folder'; Name = $f.Name
                            Command = $f.FullName; Path = $f.FullName; Location = $d
                            Verdict = $verdict; Status = $status
                            Extra = @{ Type = 'File' }
                        })
                    } catch {}
                }
            }
            foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
                try {
                    if ([string]$task.State -eq 'Disabled') { continue }
                    $isMs = (([string]$task.TaskPath) -like '\Microsoft\*')
                    foreach ($action in @($task.Actions)) {
                        if (-not $action.Execute) { continue }
                        $execute   = [Environment]::ExpandEnvironmentVariables([string]$action.Execute)
                        $arguments = [Environment]::ExpandEnvironmentVariables([string]$action.Arguments)
                        $full = ($execute + ' ' + $arguments).Trim()
                        $exe  = Get-ExePathFromCommand $execute
                        $verdict = Get-CommandVerdict $full $exe
                        $ownScriptPath = Join-Path $env:ProgramFiles 'MeshSecurityMonitor\MeshSecurityMonitor.ps1'
                        if (([string]$task.TaskName -eq 'MeshSecurityMonitor') -and ([string]$task.TaskPath -eq '\') -and ($arguments -like ('*"' + $ownScriptPath + '"*'))) { $verdict = $null }
                        if ($isMs -and -not $verdict) { continue }
                        $status = 'OK'
                        if ($verdict) { $status = 'Suspicious' }
                        $rows.Add([PSCustomObject]@{
                            Category = 'TASK'; Kind = 'Scheduled task'; Name = [string]$task.TaskName
                            Command = $full; Path = $exe; Location = [string]$task.TaskPath
                            Verdict = $verdict; Status = $status
                            Extra = @{ Type = 'Task'; TaskName = [string]$task.TaskName; TaskPath = [string]$task.TaskPath }
                        })
                    }
                } catch {}
            }
        } catch {}
        $script:StartupRows = @($rows.ToArray() | Sort-Object Status, Kind, Name)
    }

    function Find-NameThreats {
        try {
            foreach ($p in $script:Procs) {
                try {
                    $name = Get-ProcName $p
                    if (-not $name) { continue }
                    $hit = $null
                    if ($script:MalwareExact -contains $name) {
                        $hit = $name
                    } else {
                        foreach ($frag in $script:MalwareContains) {
                            if ($name.IndexOf($frag, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $frag; break }
                        }
                    }
                    if ($hit) {
                        $path = [string]$p.ExecutablePath
                        Add-Threat @{
                            Severity = 'HIGH'; Category = 'MALWARE'
                            Title    = ('Known hacking tool or malware name: ' + $name)
                            Name     = $name; ProcId = [int]$p.ProcessId; Path = $path
                            Detail   = ('Matched "{0}"  PID {1}  {2}' -f $hit, $p.ProcessId, $path)
                        }
                    }
                } catch {}
            }
        } catch {}
    }

    function Find-ParentChildThreats {
        try {
            foreach ($p in $script:Procs) {
                try {
                    $id = [int]$p.ProcessId
                    if ($id -eq $PID) { continue }
                    $parent = $script:ByPid[[int]$p.ParentProcessId]
                    if (-not $parent) { continue }
                    if ($parent.CreationDate -and $p.CreationDate -and ($parent.CreationDate -gt $p.CreationDate)) { continue }
                    $parentName = (Get-ProcName $parent).ToLowerInvariant()
                    $childName  = (Get-ProcName $p).ToLowerInvariant()
                    if ($script:ParentChildRules.ContainsKey($parentName) -and ($script:ParentChildRules[$parentName] -contains $childName)) {
                        Add-Threat @{
                            Severity = 'HIGH'; Category = 'PARENT'
                            Title    = ('Suspicious child process: {0} started {1}' -f $parentName, $childName)
                            Name     = $childName; ProcId = $id; Path = [string]$p.ExecutablePath
                            Detail   = ('Parent {0} (PID {1}) started {2} (PID {3})' -f $parentName, $parent.ProcessId, $childName, $id)
                            KeyExtra = ($parentName + '>' + $childName)
                        }
                    }
                } catch {}
            }
        } catch {}
    }

    function Find-NetworkThreats {
        try {
            foreach ($c in $script:TcpConns) {
                try {
                    $id = [int]$c.OwningProcess
                    if ($id -eq $PID) { continue }
                    $info = Get-ProcInfoById $id
                    $remotePort = [int]$c.RemotePort
                    $localPort  = [int]$c.LocalPort
                    if ($c.State -eq 'Listen') {
                        if ($script:BackdoorPorts -contains $localPort) {
                            Add-Threat @{
                                Severity = 'MEDIUM'; Category = 'NET-TCP'
                                Title    = ('Listening on backdoor-style TCP port {0}' -f $localPort)
                                Name     = $info.Name; ProcId = $id; Path = $info.Path
                                Detail   = ('{0} (PID {1}) listens on TCP {2}' -f $info.Name, $id, $localPort)
                                KeyExtra = ('listen' + $localPort)
                            }
                        }
                    } elseif ($script:BackdoorPorts -contains $remotePort) {
                        Add-Threat @{
                            Severity = 'HIGH'; Category = 'NET-TCP'
                            Title    = ('Connection to backdoor-style port {0}' -f $remotePort)
                            Name     = $info.Name; ProcId = $id; Path = $info.Path
                            Detail   = ('{0} (PID {1}) connected to {2}:{3}' -f $info.Name, $id, $c.RemoteAddress, $remotePort)
                            KeyExtra = ('remote' + $remotePort)
                        }
                    } elseif ((Test-IsExternal ([string]$c.RemoteAddress)) -and ($script:CommonPorts -notcontains $remotePort) -and $info.Path -and (Test-IsUntrusted $info.Path)) {
                        Add-Threat @{
                            Severity = 'MEDIUM'; Category = 'NET-TCP'
                            Title    = ('Unsigned program talking to the internet on port {0}' -f $remotePort)
                            Name     = $info.Name; ProcId = $id; Path = $info.Path
                            Detail   = ('{0} (PID {1}) connected to {2}:{3}' -f $info.Name, $id, $c.RemoteAddress, $remotePort)
                            KeyExtra = ('ext' + $remotePort)
                        }
                    }
                } catch {}
            }
            foreach ($u in $script:UdpEnds) {
                try {
                    $lp = [int]$u.LocalPort
                    if ($lp -ge 49152) { continue }
                    if ($script:BackdoorPorts -notcontains $lp) { continue }
                    $id = [int]$u.OwningProcess
                    if ($id -eq $PID) { continue }
                    $info = Get-ProcInfoById $id
                    Add-Threat @{
                        Severity = 'MEDIUM'; Category = 'NET-UDP'
                        Title    = ('UDP endpoint on backdoor-style port {0}' -f $lp)
                        Name     = $info.Name; ProcId = $id; Path = $info.Path
                        Detail   = ('{0} (PID {1}) uses UDP {2}' -f $info.Name, $id, $lp)
                        KeyExtra = ('udp' + $lp)
                    }
                } catch {}
            }
        } catch {}
    }

    function Find-CpuThreats {
        try {
            foreach ($p in $script:Procs) {
                try {
                    $id = [int]$p.ProcessId
                    if ($id -le 4 -or $id -eq $PID) { continue }
                    if (-not $script:CpuPct.ContainsKey($id)) { continue }
                    $pct = [double]$script:CpuPct[$id]
                    if ($pct -lt $script:CpuThreshold) { continue }
                    $path = [string]$p.ExecutablePath
                    if (-not $path) { continue }
                    if (-not (Test-IsUntrusted $path)) { continue }
                    $name = Get-ProcName $p
                    $ramMb = [Math]::Round(([double]$p.WorkingSetSize) / 1MB, 0)
                    Add-Threat @{
                        Severity = 'MEDIUM'; Category = 'CPU'
                        Title    = ('High CPU use by an unsigned program: {0}' -f $name)
                        Name     = $name; ProcId = $id; Path = $path
                        Detail   = ('PID {0}  CPU {1}% of total  RAM {2} MB' -f $id, $pct, $ramMb)
                    }
                } catch {}
            }
        } catch {}
    }

    function Find-PathThreats {
        try {
            foreach ($p in $script:Procs) {
                try {
                    $id = [int]$p.ProcessId
                    if ($id -le 4 -or $id -eq $PID) { continue }
                    $path = [string]$p.ExecutablePath
                    if (-not $path) { continue }
                    if (-not (Test-InRiskyDir $path)) { continue }
                    if (-not (Test-IsUntrusted $path)) { continue }
                    $name = Get-ProcName $p
                    Add-Threat @{
                        Severity = 'MEDIUM'; Category = 'PATH'
                        Title    = ('Unsigned program running from a risky folder: {0}' -f $name)
                        Name     = $name; ProcId = $id; Path = $path
                        Detail   = ('PID {0}  {1}' -f $id, $path)
                    }
                } catch {}
            }
        } catch {}
    }

    function Find-UnsignedThreats {
        try {
            foreach ($p in $script:Procs) {
                try {
                    $id = [int]$p.ProcessId
                    if ($id -le 4 -or $id -eq $PID) { continue }
                    if ($script:FlaggedPids.ContainsKey($id)) { continue }
                    $path = [string]$p.ExecutablePath
                    if (-not $path) { continue }
                    if (Test-WindowsPath $path) { continue }
                    if (Test-IsUntrusted $path) {
                        $name = Get-ProcName $p
                        Add-Threat @{
                            Severity = 'LOW'; Category = 'UNSIGNED'
                            Title    = ('Unsigned program: {0}' -f $name)
                            Name     = $name; ProcId = $id; Path = $path
                            Detail   = ('PID {0}  {1}' -f $id, $path)
                        }
                    }
                } catch {}
            }
        } catch {}
    }

    function Find-RevokedCertThreats {
        try {
            foreach ($p in $script:Procs) {
                $id = [int]$p.ProcessId
                if ($id -le 4 -or $id -eq $PID) { continue }
                $path = [string]$p.ExecutablePath
                if (-not $path) { continue }
                $info = Get-SigInfo $path
                if ($info.Revoked) {
                    $name = Get-ProcName $p
                    Add-Threat @{
                        Severity = 'HIGH'; Category = 'REVOKED'
                        Title    = ('Running program signed with a REVOKED certificate: {0}' -f $name)
                        Name     = $name; ProcId = $id; Path = $path
                        Detail   = ('PID {0}  Signer: {1}  {2}' -f $id, $info.Signer, $info.Message)
                    }
                }
            }
        } catch {}
    }

    function Find-ProcessIntegrityThreats {
        # Lightweight, read-only "hollowing" indicator: ask two different OS
        # sources (WMI and the .NET Process class) what file backs the same PID.
        # A real hollowed/injected process sometimes reports a different path
        # from each source. This does NOT read other processes' memory, so it
        # catches only some cases and can occasionally be wrong for processes
        # that re-exec or that the current user cannot query; treat it as one
        # signal among several, not a definitive verdict.
        try {
            foreach ($p in $script:Procs) {
                $id = [int]$p.ProcessId
                if ($id -le 4 -or $id -eq $PID) { continue }
                $cimPath = ConvertTo-PlainPath ([string]$p.ExecutablePath)
                if (-not $cimPath) { continue }
                $netPath = ''
                try {
                    $proc = Get-Process -Id $id -ErrorAction Stop
                    $netPath = ConvertTo-PlainPath ([string]$proc.Path)
                } catch { continue }
                if (-not $netPath) { continue }
                # Same file spelled differently (8.3 short name, junction, drive mapping):
                # both paths exist and the contents are identical -> not a mismatch.
                $sameFile = $false
                if ($cimPath.ToLowerInvariant() -eq $netPath.ToLowerInvariant()) {
                    $sameFile = $true
                } elseif ((Test-Path -LiteralPath $cimPath -PathType Leaf) -and (Test-Path -LiteralPath $netPath -PathType Leaf)) {
                    $h1 = Get-FileSha256 $cimPath
                    $h2 = Get-FileSha256 $netPath
                    if ($h1 -and ($h1 -eq $h2)) { $sameFile = $true }
                }
                if (-not $sameFile) {
                    $stk = ''
                    try { $stk = [string](Get-Process -Id $id -ErrorAction Stop).StartTime.Ticks } catch {}
                    if (-not (Test-SeenTwice ('int|' + $id + '|' + $stk + '|' + $netPath.ToLowerInvariant()))) { continue }
                    $name = Get-ProcName $p
                    Add-Threat @{
                        Severity = 'MEDIUM'; Category = 'INTEGRITY'
                        Title    = ('Process identity mismatch (possible hollowing/injection): {0}' -f $name)
                        Name     = $name; ProcId = $id; Path = $cimPath
                        Detail   = ('PID {0}  WMI reports: {1}  |  OS reports: {2}' -f $id, $cimPath, $netPath)
                    }
                }
            }
        } catch {}
    }

    function Get-TasklistIds {
        # PIDs as reported by tasklist.exe. It is a separate program, so a hiding
        # trick that only affects this PowerShell process does not fool it.
        $ids = New-Object 'System.Collections.Generic.HashSet[int]'
        try {
            $exe = Join-Path $env:SystemRoot 'System32\tasklist.exe'
            if (Test-Path -LiteralPath $exe -PathType Leaf) {
                foreach ($line in @(& $exe /fo csv /nh 2>$null)) {
                    $f = ([string]$line) -split '","'
                    if ($f.Count -ge 2) {
                        $n = 0
                        if ([int]::TryParse($f[1].Trim('"'), [ref]$n)) { [void]$ids.Add($n) }
                    }
                }
            }
        } catch {}
        return ,$ids
    }

    function Find-RootkitThreats {
        # Cross-view check with three views of the process list: WMI, the .NET
        # process list and tasklist.exe. A process is reported only when the views
        # disagree AND the disagreement is still there when that single PID is asked
        # about again, so a program that merely started between two queries is never
        # reported. It is one extra signal, not proof: a kernel-level rootkit that
        # hides from every API will not be seen this way.
        try {
            $snapTime = $script:LastSnap
            $cimIds = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($p in $script:Procs) { [void]$cimIds.Add([int]$p.ProcessId) }
            $netProcs = @(Get-Process -ErrorAction SilentlyContinue)
            $netIds = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($np in $netProcs) { [void]$netIds.Add([int]$np.Id) }
            $tlIds = Get-TasklistIds
            # If the WMI list is clearly incomplete (WMI was busy), part 1 is skipped:
            # every process would look "hidden" and the result would be meaningless.
            $wmiComplete = ($netProcs.Count -gt 0) -and ($cimIds.Count -ge [int]($netProcs.Count * 0.8))
            $part1 = @()
            if ($wmiComplete) { $part1 = $netProcs }
            # 1. Seen by the .NET process list but not by WMI
            foreach ($np in $part1) {
                $id = [int]$np.Id
                if ($id -le 4 -or $id -eq $PID) { continue }
                if ($cimIds.Contains($id)) { continue }
                $startedLater = $false
                try { if ($snapTime -and ($np.StartTime -ge $snapTime.AddSeconds(-1))) { $startedLater = $true } } catch {}
                if ($startedLater) { continue }
                $again = $null
                try { $again = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = {0}' -f $id) -ErrorAction Stop } catch {}
                if ($again) { continue }
                $alive = $false
                try { $null = Get-Process -Id $id -ErrorAction Stop; $alive = $true } catch {}
                if (-not $alive) { continue }
                $stk = ''
                try { $stk = [string]$np.StartTime.Ticks } catch {}
                if (-not (Test-SeenTwice ('wmi|' + $id + '|' + $stk))) { continue }
                $name = [string]$np.ProcessName
                $path = ''
                try { $path = [string]$np.Path } catch {}
                Add-Threat @{
                    Severity = 'MEDIUM'; Category = 'ROOTKIT'
                    Title    = ('Process visible to Windows but not to WMI: {0}' -f $name)
                    Name     = $name; ProcId = $id; Path = $path
                    Detail   = ('PID {0} shows up in the normal process list but WMI, used by most security tools, cannot see it (checked twice). This can mean hiding software is active.' -f $id)
                    KeyExtra = 'wmi'
                }
            }
            # 2. Seen by tasklist.exe and WMI but not by this PowerShell process
            foreach ($id in @($tlIds)) {
                if ($id -le 4 -or $id -eq $PID) { continue }
                if ($netIds.Contains($id)) { continue }
                $visible = $false
                try { $null = Get-Process -Id $id -ErrorAction Stop; $visible = $true } catch {}
                if ($visible) { continue }
                $cim = $null
                try { $cim = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = {0}' -f $id) -ErrorAction Stop } catch {}
                if (-not $cim) { continue }
                $ctk = ''
                try { $ctk = [string]([datetime]$cim.CreationDate).Ticks } catch {}
                if (-not (Test-SeenTwice ('tl|' + $id + '|' + $ctk))) { continue }
                $cname = [System.IO.Path]::GetFileNameWithoutExtension([string]$cim.Name)
                Add-Threat @{
                    Severity = 'MEDIUM'; Category = 'ROOTKIT'
                    Title    = ('Process visible to tasklist and WMI but hidden from PowerShell: {0}' -f $cname)
                    Name     = $cname; ProcId = $id; Path = [string]$cim.ExecutablePath
                    Detail   = ('PID {0} is listed by tasklist.exe and WMI but this program cannot see it in the normal process list (checked twice). Something may be hiding it from this program only.' -f $id)
                    KeyExtra = 'tasklist'
                }
            }
        } catch {}
    }

    function Find-LiveCommandThreats {
        # Looks for an obfuscated/encoded command line on an ALREADY RUNNING
        # process (not just a saved startup entry) - the signature of a
        # fileless attack carried out through PowerShell, mshta, rundll32, etc.
        try {
            foreach ($p in $script:Procs) {
                $id = [int]$p.ProcessId
                if ($id -le 4 -or $id -eq $PID) { continue }
                $cmd = [string]$p.CommandLine
                if (-not $cmd) { continue }
                $liveRisk = Get-LiveCommandRisk $cmd (Get-ProcName $p)
                if ($liveRisk) {
                    $name = Get-ProcName $p
                    $liveDetail = ('{0}. PID {1}  {2}' -f $liveRisk.Reason, $id, (Limit-Text $cmd 200))
                    if ($liveRisk.Decoded) { $liveDetail += '  |  Decoded: ' + (Limit-Text ([string]$liveRisk.Decoded) 200) }
                    Add-Threat @{
                        Severity = [string]$liveRisk.Severity; Category = 'FILELESS'
                        Title    = ('Suspicious command line on a running process: {0}' -f $name)
                        Name     = $name; ProcId = $id; Path = [string]$p.ExecutablePath
                        Detail   = $liveDetail
                        KeyExtra = (Limit-Text $cmd 80)
                    }
                }
            }
        } catch {}
    }

    function Find-WmiPersistenceThreats {
        # Hunts for the classic "fileless" WMI persistence trio: a filter that
        # watches for an event, a consumer that runs a command when it fires,
        # and a binding that connects the two. Legitimate OEM/UPS/printer tools
        # occasionally register these too, so treat a hit as "review this",
        # not an automatic verdict, before removing anything.
        try {
            $consumers = @()
            try { $consumers += @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'CommandLineEventConsumer' -ErrorAction Stop) } catch {}
            try { $consumers += @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'ActiveScriptEventConsumer' -ErrorAction Stop) } catch {}
            foreach ($c in $consumers) {
                $cname = [string]$c.Name
                $cmdline = [string]$c.CommandLineTemplate
                if (-not $cmdline) { $cmdline = [string]$c.ScriptText }
                Add-Threat @{
                    Severity = 'HIGH'; Category = 'WMIPERSIST'
                    Title    = ('WMI event consumer found (fileless persistence): {0}' -f $cname)
                    Name     = $cname; ProcId = 0; Path = ''
                    Detail   = ('This runs automatically when its matching event fires, with nothing on disk to scan. Command/script: {0}' -f (Limit-Text $cmdline 200))
                    KeyExtra = $cname
                }
            }
        } catch {}
    }

    function Find-HostsThreats {
        try {
            $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
            if (-not (Test-Path -LiteralPath $hostsPath)) { return }
            $item = Get-Item -LiteralPath $hostsPath
            if (((Get-Date) - $item.LastWriteTime).TotalHours -gt 24) { return }
            $entries = @(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue | Where-Object {
                $_ -and ($_.Trim() -ne '') -and ($_.Trim() -notmatch '^#') -and ($_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$')
            })
            if ($entries.Count -gt 0) {
                Add-Threat @{
                    Severity = 'MEDIUM'; Category = 'HOSTS'
                    Title    = 'The hosts file was modified in the last 24 hours'
                    Name     = 'hosts'; ProcId = 0; Path = $hostsPath
                    Detail   = ('Last change {0}; {1} custom entries' -f $item.LastWriteTime, $entries.Count)
                    KeyExtra = [string]$item.LastWriteTime.Ticks
                    Extra    = $entries
                }
            }
        } catch {}
    }

    function Find-StartupThreats {
        try {
            foreach ($r in $script:StartupRows) {
                if (-not $r.Verdict) { continue }
                $title = 'Suspicious startup entry: ' + $r.Name
                if ($r.Category -eq 'TASK') { $title = 'Suspicious scheduled task: ' + $r.Name }
                Add-Threat @{
                    Severity = 'MEDIUM'; Category = [string]$r.Category
                    Title    = $title
                    Name     = [string]$r.Name; ProcId = 0; Path = [string]$r.Path
                    Detail   = ('{0} | {1}' -f $r.Verdict, (Limit-Text ([string]$r.Command) 150))
                    KeyExtra = [string]$r.Location
                    Extra    = $r.Extra
                }
            }
        } catch {}
    }

    # ---- Certificate quality: weak signals about validly signed programs ----
    function ConvertTo-NameTokens {
        param([string]$Text)
        $t = ([string]$Text).ToLowerInvariant()
        $t = [regex]::Replace($t, '[^a-z0-9 ]', ' ')
        $stop = @('inc', 'llc', 'ltd', 'limited', 'corp', 'corporation', 'co', 'company', 'gmbh', 'the', 'and', 'software', 'technologies', 'technology', 'systems', 'international', 'group', 'foundation', 'project')
        return @($t.Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries) | Where-Object { ($_.Length -ge 3) -and ($stop -notcontains $_) })
    }

    function Test-PublisherMatch {
        # $true when the company written in the file's version info shares a name part
        # with the certificate's publisher, or when there is nothing to compare.
        param([string]$Company, [string]$SignerSubject)
        $ct = @(ConvertTo-NameTokens $Company)
        if ($ct.Count -eq 0) { return $true }
        $st = @(ConvertTo-NameTokens $SignerSubject)
        if ($st.Count -eq 0) { return $true }
        foreach ($c in $ct) {
            foreach ($t in $st) {
                if ($t -eq $c) { return $true }
                if (($c.Length -ge 4) -and ($t.Length -ge 4) -and ($t.Contains($c) -or $c.Contains($t))) { return $true }
            }
        }
        return $false
    }

    function Find-CertQualityThreats {
        # Two WEAK signals (LOW) about running programs with a valid signature:
        #  - the certificate was issued less than 14 days ago
        #  - the publisher in the certificate does not match the company name that
        #    the file itself declares. Open-source programs often differ, so this is
        #    only a hint to look closer.
        try {
            foreach ($p in $script:Procs) {
                try {
                    $id = [int]$p.ProcessId
                    if ($id -le 4 -or $id -eq $PID) { continue }
                    $path = [string]$p.ExecutablePath
                    if (-not $path) { continue }
                    if (Test-WindowsPath $path) { continue }
                    $info = Get-SigInfo $path
                    if ($info.Status -ne 'Valid') { continue }
                    $name = Get-ProcName $p
                    if ($info.NotBefore -and ($info.NotBefore -gt (Get-Date).AddDays(-14))) {
                        Add-Threat @{
                            Severity = 'LOW'; Category = 'CERT'
                            Title    = ('Signed with a very new certificate: {0}' -f $name)
                            Name     = $name; ProcId = $id; Path = $path
                            Detail   = ('PID {0}  Certificate issued {1:yyyy-MM-dd}  Signer: {2}' -f $id, $info.NotBefore, $info.Signer)
                            KeyExtra = 'newcert'
                        }
                    }
                    $ck = $path.ToLowerInvariant()
                    if (-not $script:CompanyCache.ContainsKey($ck)) {
                        $company = ''
                        try { $company = [string](Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo.CompanyName } catch {}
                        if ($script:CompanyCache.Count -gt 2000) { $script:CompanyCache = @{} }
                        $script:CompanyCache[$ck] = $company
                    }
                    $company = [string]$script:CompanyCache[$ck]
                    if ($company -and (-not (Test-PublisherMatch $company ([string]$info.Signer)))) {
                        Add-Threat @{
                            Severity = 'LOW'; Category = 'PUBLISHER'
                            Title    = ('Publisher name does not match the file info: {0}' -f $name)
                            Name     = $name; ProcId = $id; Path = $path
                            Detail   = ('PID {0}  File says: {1}  |  Certificate says: {2}' -f $id, $company, (Limit-Text ([string]$info.Signer) 120))
                            KeyExtra = 'publisher'
                        }
                    }
                } catch {}
            }
        } catch {}
    }

    # ---- Known-bad SHA-256 list (badhashes.txt in the data folder) ----
    function Import-BadHashSet {
        # Reads badhashes.txt (yours) and badhashes_feed.txt (optional downloaded list).
        param([string]$File)
        if ([string]::IsNullOrWhiteSpace($File)) { return $null }
        $files = New-Object 'System.Collections.Generic.List[string]'
        $files.Add($File)
        try { $files.Add((Join-Path (Split-Path -Parent $File) 'badhashes_feed.txt')) } catch {}
        $existing = New-Object 'System.Collections.Generic.List[string]'
        $stamp = ''
        foreach ($f in $files) {
            if (Test-Path -LiteralPath $f -PathType Leaf) {
                $existing.Add($f)
                try { $stamp += ([string](Get-Item -LiteralPath $f -ErrorAction Stop).LastWriteTimeUtc.Ticks + ';') } catch {}
            }
        }
        if ($existing.Count -eq 0) { return $null }
        if ($script:BadHashes -and ($script:BadHashStamp -eq $stamp)) { return ,$script:BadHashes }
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($f in $existing) {
            try {
                foreach ($line in @(Get-Content -LiteralPath $f -Encoding UTF8 -ErrorAction Stop)) {
                    $m = [regex]::Match([string]$line, '(?i)\b([a-f0-9]{64})\b')
                    if ($m.Success) { [void]$set.Add($m.Groups[1].Value.ToLowerInvariant()) }
                }
            } catch {}
        }
        $script:BadHashes = $set
        $script:BadHashStamp = $stamp
        return ,$set
    }

    function Find-HashThreats {
        # Compares the SHA-256 of every running program outside C:\Windows with the
        # list in badhashes.txt. Nothing is hashed while the list is empty.
        try {
            $bad = Import-BadHashSet $script:BadHashFile
            if ((-not $bad) -or ($bad.Count -eq 0)) { return }
            foreach ($p in $script:Procs) {
                try {
                    $id = [int]$p.ProcessId
                    if ($id -le 4 -or $id -eq $PID) { continue }
                    $path = [string]$p.ExecutablePath
                    if (-not $path) { continue }
                    if (Test-WindowsPath $path) { continue }
                    $len = 0
                    try { $len = (New-Object System.IO.FileInfo -ArgumentList $path).Length } catch {}
                    if ($len -gt 300MB) { continue }
                    $h = Get-FileSha256 $path
                    if ($h -and $bad.Contains($h)) {
                        $name = Get-ProcName $p
                        Add-Threat @{
                            Severity = 'HIGH'; Category = 'HASH'
                            Title    = ('Program matches your known-bad hash list: {0}' -f $name)
                            Name     = $name; ProcId = $id; Path = $path
                            Detail   = ('PID {0}  SHA-256 {1}' -f $id, $h)
                            KeyExtra = $h
                        }
                    }
                } catch {}
            }
        } catch {}
    }

    # ---- Script content scan: suspicious text inside script files ----
    function Test-ScriptContent {
        param([string]$Path)
        $res = [PSCustomObject]@{ Score = 0; Labels = @(); Skipped = $true }
        try {
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if (($item.Length -gt 1MB) -or ($item.Length -eq 0)) { return $res }
            $ck = ('{0}|{1}|{2}' -f $Path.ToLowerInvariant(), $item.Length, $item.LastWriteTimeUtc.Ticks)
            if ($script:ContentCache.ContainsKey($ck)) { return $script:ContentCache[$ck] }
            if ($script:ContentCache.Count -gt 1000) { $script:ContentCache = @{} }
            $text = [System.IO.File]::ReadAllText($Path)
            $score = 0
            $labels = New-Object 'System.Collections.Generic.List[string]'
            foreach ($rule in $script:ContentRules) {
                if ($text -match $rule.Rx) {
                    $score += [int]$rule.Weight
                    $labels.Add([string]$rule.Label)
                }
            }
            $res = [PSCustomObject]@{ Score = $score; Labels = @($labels.ToArray()); Skipped = $false }
            $script:ContentCache[$ck] = $res
        } catch {}
        return $res
    }

    function Get-ScriptFilesFromCommand {
        param([string]$Command)
        $out = New-Object 'System.Collections.Generic.List[string]'
        if ([string]::IsNullOrWhiteSpace($Command)) { return ,$out }
        foreach ($m in [regex]::Matches($Command, '(?i)[a-z]:\\[^"<>|?*\r\n]*?\.(?:ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd)(?=["\s]|$)')) {
            $out.Add([string]$m.Value)
        }
        return ,$out
    }

    function Find-ScriptContentThreats {
        # Reads the TEXT of script files that running processes and startup entries
        # point to (up to 60 files per scan, each at most 1 MB) and looks for
        # suspicious building blocks. A single weak hit is ignored on purpose.
        try {
            $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]'
            $ordered = New-Object 'System.Collections.Generic.List[string]'
            $sources = New-Object 'System.Collections.Generic.List[string]'
            foreach ($p in $script:Procs) {
                $id = [int]$p.ProcessId
                if ($id -le 4 -or $id -eq $PID) { continue }
                $cmd = [string]$p.CommandLine
                if ($cmd) { $sources.Add($cmd) }
            }
            foreach ($row in $script:StartupRows) {
                if ($row.Command) { $sources.Add([string]$row.Command) }
            }
            foreach ($src in $sources) {
                foreach ($f in (Get-ScriptFilesFromCommand $src)) {
                    if ($seenPaths.Add($f.ToLowerInvariant())) { $ordered.Add($f) }
                }
            }
            $checked = 0
            foreach ($file in $ordered) {
                if ($checked -ge 60) { break }
                try {
                    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
                    if (Test-WindowsPath $file) { continue }
                    if ($script:SkipPaths -contains $file.ToLowerInvariant()) { continue }
                    $checked++
                    $cr = Test-ScriptContent $file
                    if ($cr.Score -lt 2) { continue }
                    $sev = 'MEDIUM'
                    if ($cr.Score -ge 5) { $sev = 'HIGH' }
                    $fname = [System.IO.Path]::GetFileNameWithoutExtension($file)
                    Add-Threat @{
                        Severity = $sev; Category = 'CONTENT'
                        Title    = ('Suspicious content inside script: {0}' -f [System.IO.Path]::GetFileName($file))
                        Name     = $fname; ProcId = 0; Path = $file
                        Detail   = ('Score {0}. The file text: {1}' -f $cr.Score, (@($cr.Labels) -join '; '))
                        KeyExtra = 'content'
                    }
                } catch {}
            }
        } catch {}
    }

    # ---- SHA-256 fingerprint of a file, cached by path + size + write time ----
    function Get-FileSha256 {
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
        try {
            if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            $ck = ('{0}|{1}|{2}' -f $Path.ToLowerInvariant(), $item.Length, $item.LastWriteTimeUtc.Ticks)
            if ($script:HashCache.ContainsKey($ck)) { return [string]$script:HashCache[$ck] }
            if ($script:HashCache.Count -gt 2000) { $script:HashCache = @{} }
            $h = ([string](Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash).ToLowerInvariant()
            $script:HashCache[$ck] = $h
            return $h
        } catch {
            return ''
        }
    }

    # ---- Baseline: what "normal" looked like the first time (saved to baseline.json) ----
    function Import-Baseline {
        param([string]$File)
        $h = @{}
        try {
            if ($File -and (Test-Path -LiteralPath $File)) {
                $o = Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($o) {
                    foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value }
                }
            }
        } catch {}
        return $h
    }

    function Save-Baseline {
        param([string]$File)
        try {
            if (-not $File) { return }
            $dir = Split-Path -Parent $File
            if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
            ($script:Baseline | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $File -Encoding UTF8
        } catch {}
    }

    function Get-CleanList {
        param($Items)
        $out = New-Object 'System.Collections.Generic.List[string]'
        foreach ($i in @($Items)) {
            $s = [string]$i
            if ($s -and (-not $s.StartsWith('N/A'))) { $out.Add($s) }
        }
        return @($out.ToArray() | Sort-Object -Unique)
    }

    # ---- 1. Windows Defender: new exclusions, real-time protection switched off ----
    function Find-DefenderThreats {
        $pref = $null
        try { $pref = Get-MpPreference -ErrorAction Stop } catch { return }
        try {
            $bl = $script:Baseline
            $sets = @(
                @{ Key = 'DefPath'; Kind = 'Path';      Cur = @(Get-CleanList $pref.ExclusionPath) },
                @{ Key = 'DefProc'; Kind = 'Process';   Cur = @(Get-CleanList $pref.ExclusionProcess) },
                @{ Key = 'DefExt';  Kind = 'Extension'; Cur = @(Get-CleanList $pref.ExclusionExtension) }
            )
            foreach ($s in $sets) {
                if (-not $bl.ContainsKey($s.Key)) {
                    $bl[$s.Key] = @($s.Cur)
                    $script:BaselineDirty = $true
                    continue
                }
                $known = @($bl[$s.Key])
                foreach ($v in $s.Cur) {
                    if ($known -contains $v) { continue }
                    Add-Threat @{
                        Severity = 'HIGH'; Category = 'DEFENDER'
                        Title    = ('New Windows Defender exclusion ({0}): {1}' -f $s.Kind.ToLowerInvariant(), $v)
                        Name     = $v; ProcId = 0; Path = ''
                        Detail   = 'Defender no longer scans this item. Malware often adds an exclusion first. If you did not add it, remove it.'
                        KeyExtra = $s.Kind
                        Extra    = @{ Type = 'DefExcl'; Kind = $s.Kind; Value = $v }
                    }
                }
            }
            $rt = $null
            try {
                $st = Get-MpComputerStatus -ErrorAction Stop
                $rt = [bool]$st.RealTimeProtectionEnabled
            } catch {}
            if ($null -ne $rt) {
                if (-not $bl.ContainsKey('DefRt')) {
                    $bl['DefRt'] = $rt
                    $script:BaselineDirty = $true
                } elseif ([bool]$bl['DefRt'] -and (-not $rt)) {
                    Add-Threat @{
                        Severity = 'HIGH'; Category = 'DEFENDER'
                        Title    = 'Windows Defender real-time protection was turned off'
                        Name     = 'realtime-protection'; ProcId = 0; Path = ''
                        Detail   = 'Real-time protection was on when the baseline was saved and is off now.'
                        KeyExtra = 'rt-off'
                        Extra    = @{ Type = 'DefRt' }
                    }
                } elseif ((-not [bool]$bl['DefRt']) -and $rt) {
                    $bl['DefRt'] = $true
                    $script:BaselineDirty = $true
                }
            }
        } catch {}
    }

    # ---- 2. Accounts: new local users, new members of Administrators ----
    function Get-LocalUserNames {
        $names = $null
        try {
            $names = @(Get-LocalUser -ErrorAction Stop | ForEach-Object { [string]$_.Name })
        } catch {
            try {
                $names = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
            } catch { $names = $null }
        }
        if ($null -eq $names) { return $null }
        return [PSCustomObject]@{ Names = @($names | Sort-Object -Unique) }
    }

    function Get-AdminMemberNames {
        try {
            $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $groupName = ($sid.Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
            $group = [ADSI]('WinNT://./{0},group' -f $groupName)
            $names = New-Object 'System.Collections.Generic.List[string]'
            foreach ($m in @($group.psbase.Invoke('Members'))) {
                $adsPath = [string]$m.GetType().InvokeMember('ADsPath', [System.Reflection.BindingFlags]::GetProperty, $null, $m, $null)
                $names.Add((($adsPath -replace '^WinNT://', '') -replace '/', '\'))
            }
            return [PSCustomObject]@{ Names = @($names.ToArray() | Sort-Object -Unique) }
        } catch {
            return $null
        }
    }

    function Test-AccountActionSafe {
        # Never let a "Fix" button lock the person out of their own PC:
        # refuses to touch the account you are currently signed in as, and
        # refuses to remove the last member of Administrators.
        param([string]$Action, [string]$Account)
        $shortAcc = (([string]$Account) -split '\\')[-1]
        $me = [string]$env:USERNAME
        if ($shortAcc -and $me -and ($shortAcc -ieq $me)) {
            return @{ Ok = $false; Reason = 'Refused: this is the account you are currently signed in as.' }
        }
        if ($Action -eq 'RemoveAdmin') {
            try {
                $admins = Get-AdminMemberNames
                if ($admins) {
                    $remaining = @($admins.Names | Where-Object { (($_ -split '\\')[-1]) -ine $shortAcc })
                    if ($remaining.Count -eq 0) {
                        return @{ Ok = $false; Reason = 'Refused: this is the last member of the Administrators group. Removing it could lock everyone out of admin access on this PC.' }
                    }
                }
            } catch {}
        }
        return @{ Ok = $true; Reason = '' }
    }

    function Find-AccountThreats {
        try {
            $bl = $script:Baseline
            $u = Get-LocalUserNames
            if ($u) {
                if (-not $bl.ContainsKey('Users')) {
                    $bl['Users'] = @($u.Names)
                    $script:BaselineDirty = $true
                } else {
                    $known = @($bl['Users'])
                    foreach ($n in $u.Names) {
                        if ($known -contains $n) { continue }
                        Add-Threat @{
                            Severity = 'MEDIUM'; Category = 'ACCOUNT'
                            Title    = ('New local user account: ' + $n)
                            Name     = $n; ProcId = 0; Path = ''
                            Detail   = 'A new user account exists on this PC. If you did not create it, disable it.'
                            KeyExtra = 'user'
                            Extra    = @{ Type = 'NewUser'; Account = $n }
                        }
                    }
                }
            }
            $a = Get-AdminMemberNames
            if ($a) {
                if (-not $bl.ContainsKey('Admins')) {
                    $bl['Admins'] = @($a.Names)
                    $script:BaselineDirty = $true
                } else {
                    $known = @($bl['Admins'])
                    foreach ($n in $a.Names) {
                        if ($known -contains $n) { continue }
                        Add-Threat @{
                            Severity = 'HIGH'; Category = 'ACCOUNT'
                            Title    = ('New member of the Administrators group: ' + $n)
                            Name     = $n; ProcId = 0; Path = ''
                            Detail   = 'This account now has full control of the PC. If you did not add it, remove it.'
                            KeyExtra = 'admin'
                            Extra    = @{ Type = 'NewAdmin'; Account = $n }
                        }
                    }
                }
            }
        } catch {}
    }

    # ---- 3. Remote Desktop turned on ----
    function Find-RdpThreats {
        try {
            $v = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction Stop
            $on = ([int]$v -eq 0)
            $bl = $script:Baseline
            if (-not $bl.ContainsKey('Rdp')) {
                $bl['Rdp'] = $on
                $script:BaselineDirty = $true
                return
            }
            $was = [bool]$bl['Rdp']
            if ($on -and (-not $was)) {
                Add-Threat @{
                    Severity = 'HIGH'; Category = 'RDP'
                    Title    = 'Remote Desktop was turned on'
                    Name     = 'remote-desktop'; ProcId = 0; Path = ''
                    Detail   = 'Remote Desktop was off when the baseline was saved. Anyone with a password can now connect remotely.'
                    KeyExtra = 'rdp-on'
                    Extra    = @{ Type = 'Rdp' }
                }
            } elseif ((-not $on) -and $was) {
                $bl['Rdp'] = $false
                $script:BaselineDirty = $true
            }
        } catch {}
    }

    function Find-BaselineReviewThreats {
        # Reported on EVERY scan until the person accepts each item with "Trust this"
        # (it does not vanish after the first scan). Whatever the first scan captured as
        # "normal" is surfaced here so the person can look it over, instead of
        # it being accepted silently - a suspicious admin or an already-open
        # RDP port should not disappear into the baseline unseen.
        try {
            $bl = $script:Baseline
            foreach ($n in @($bl['Admins'])) {
                if (-not $n) { continue }
                Add-Threat @{
                    Severity = 'MEDIUM'; Category = 'BASELINE'
                    Title    = ('Starting baseline - existing administrator: ' + $n)
                    Name     = $n; ProcId = 0; Path = ''
                    Detail   = 'This account was already an Administrator the first time Mesh Security Monitor ran, so it counts as normal. Please check that you recognize it. This item stays listed until you press Trust this.'
                    KeyExtra = 'baseline-admin'
                }
            }
            if ($bl.ContainsKey('Rdp') -and [bool]$bl['Rdp']) {
                Add-Threat @{
                    Severity = 'MEDIUM'; Category = 'BASELINE'
                    Title    = 'Starting baseline - Remote Desktop was already on'
                    Name     = 'remote-desktop'; ProcId = 0; Path = ''
                    Detail   = 'Remote Desktop was already enabled the first time this program ran, so that is being saved as the normal state. If you do not use Remote Desktop, consider turning it off. This item stays listed until you press Trust this.'
                    KeyExtra = 'baseline-rdp'
                }
            }
        } catch {}
    }

    # ---- 5. Failed sign-in attempts (Windows Security log, event 4625) ----
    function Find-LogonThreats {
        try {
            $windowMin = 10
            $start = (Get-Date).AddMinutes(-$windowMin)
            $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $start } -MaxEvents 300 -ErrorAction SilentlyContinue)
            $count = $found.Count
            if ($count -lt $script:LogonThreshold) { return }
            $ips = @{}
            $users = @{}
            foreach ($ev in @($found | Select-Object -First 100)) {
                try {
                    $x = [xml]$ev.ToXml()
                    $ip = ''
                    $user = ''
                    foreach ($d in @($x.Event.EventData.Data)) {
                        if ($d.Name -eq 'IpAddress') { $ip = [string]$d.'#text' }
                        elseif ($d.Name -eq 'TargetUserName') { $user = [string]$d.'#text' }
                    }
                    if ($ip -and $ip -ne '-' -and $ip -ne '::1' -and $ip -ne '127.0.0.1') { $ips[$ip] = 1 + [int]$ips[$ip] }
                    if ($user) { $users[$user] = 1 + [int]$users[$user] }
                } catch {}
            }
            $topIps   = @($ips.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object { '{0} ({1})' -f $_.Key, $_.Value })
            $topUsers = @($users.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object { '{0} ({1})' -f $_.Key, $_.Value })
            $detail = ('{0} failed sign-ins in the last {1} minutes.' -f $count, $windowMin)
            if ($topUsers.Count -gt 0) { $detail += ' Accounts tried: ' + ($topUsers -join ', ') + '.' }
            if ($topIps.Count -gt 0) { $detail += ' Source: ' + ($topIps -join ', ') + '.' }
            $sev = 'MEDIUM'
            if ($count -ge ($script:LogonThreshold * 4)) { $sev = 'HIGH' }
            $bucket = [string][Math]::Floor([double](Get-Date).Ticks / 6000000000.0)
            Add-Threat @{
                Severity = $sev; Category = 'LOGON'
                Title    = ('{0} failed sign-in attempts in the last {1} minutes' -f $count, $windowMin)
                Name     = 'failed-logons'; ProcId = 0; Path = ''
                Detail   = (Limit-Text $detail 300)
                KeyExtra = $bucket
                Extra    = @{ Type = 'Logons' }
            }
        } catch {}
    }

    # ---- v1.6: persistence beyond Run keys - services, Winlogon, IFEO, AppInit ----
    function Find-ServiceThreats {
        # Flags services whose program is NOT a Windows file, sits in a user-writable
        # folder AND is unsigned/invalid. Legitimate services in Program Files or
        # signed ones are left alone on purpose.
        try {
            foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)) {
                try {
                    $cmd = [string]$svc.PathName
                    if (-not $cmd) { continue }
                    $exe = Get-ExePathFromCommand ([Environment]::ExpandEnvironmentVariables($cmd))
                    if (-not $exe) { continue }
                    if (Test-WindowsPath $exe) { continue }
                    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
                    if (-not (Test-InRiskyDir $exe)) { continue }
                    if (-not (Test-IsUntrusted $exe)) { continue }
                    Add-Threat @{
                        Severity = 'MEDIUM'; Category = 'SERVICE'
                        Title    = ('Unsigned Windows service in a user-writable folder: {0}' -f $svc.Name)
                        Name     = [string]$svc.Name; ProcId = 0; Path = $exe
                        Detail   = ('Service state {0}, start mode {1}. Services run in the background with high rights and survive reboots.' -f $svc.State, $svc.StartMode)
                        KeyExtra = 'svc'
                        Extra    = @{ Type = 'Service'; ServiceName = [string]$svc.Name }
                    }
                } catch {}
            }
        } catch {}
    }

    function Find-LogonPersistenceThreats {
        try {
            $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            $shell = $null
            try { $shell = [string](Get-ItemPropertyValue -LiteralPath $wl -Name 'Shell' -ErrorAction Stop) } catch {}
            if ($shell -and ($shell.Trim().ToLowerInvariant() -ne 'explorer.exe')) {
                Add-Threat @{
                    Severity = 'HIGH'; Category = 'PERSIST'
                    Title    = 'Winlogon Shell was changed'
                    Name     = 'winlogon-shell'; ProcId = 0; Path = ''
                    Detail   = ('The Windows shell is normally explorer.exe. It is now: ' + (Limit-Text $shell 200) + '. Fix it in the registry: ' + $wl)
                    KeyExtra = $shell
                }
            }
            $ui = $null
            try { $ui = [string](Get-ItemPropertyValue -LiteralPath $wl -Name 'Userinit' -ErrorAction Stop) } catch {}
            if ($ui) {
                $okUi = (Join-Path $env:SystemRoot 'System32\userinit.exe').ToLowerInvariant()
                $extraUi = @($ui.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -and ($_.ToLowerInvariant() -ne $okUi) })
                if ($extraUi.Count -gt 0) {
                    Add-Threat @{
                        Severity = 'HIGH'; Category = 'PERSIST'
                        Title    = 'Winlogon Userinit contains an extra program'
                        Name     = 'winlogon-userinit'; ProcId = 0; Path = ''
                        Detail   = ('Extra entries run at every sign-in: ' + (Limit-Text ($extraUi -join ', ') 200) + '. Registry: ' + $wl)
                        KeyExtra = ($extraUi -join ',')
                    }
                }
            }
            $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
            $access = @('sethc.exe', 'utilman.exe', 'osk.exe', 'narrator.exe', 'magnify.exe', 'displayswitch.exe', 'atbroker.exe')
            foreach ($k in @(Get-ChildItem -LiteralPath $ifeo -ErrorAction SilentlyContinue)) {
                try {
                    $dbg = [string]$k.GetValue('Debugger')
                    if ([string]::IsNullOrWhiteSpace($dbg)) { continue }
                    $target = [string]$k.PSChildName
                    $sev = 'MEDIUM'
                    if ($access -contains $target.ToLowerInvariant()) { $sev = 'HIGH' }
                    Add-Threat @{
                        Severity = $sev; Category = 'PERSIST'
                        Title    = ('Debugger hijack (IFEO) on {0}' -f $target)
                        Name     = $target; ProcId = 0; Path = ''
                        Detail   = ('Whenever {0} starts, Windows runs this instead: {1}. Malware uses this to replace programs or get a SYSTEM prompt at the sign-in screen. A few developer tools set it legitimately.' -f $target, (Limit-Text $dbg 200))
                        KeyExtra = $dbg
                    }
                } catch {}
            }
            foreach ($aik in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
                $aid = $null
                try { $aid = [string](Get-ItemPropertyValue -LiteralPath $aik -Name 'AppInit_DLLs' -ErrorAction Stop) } catch {}
                if (-not [string]::IsNullOrWhiteSpace($aid)) {
                    Add-Threat @{
                        Severity = 'HIGH'; Category = 'PERSIST'
                        Title    = 'AppInit_DLLs is set (a DLL is loaded into programs)'
                        Name     = 'appinit-dlls'; ProcId = 0; Path = ''
                        Detail   = ('Every program that uses user32.dll loads: ' + (Limit-Text $aid 200) + '. Registry: ' + $aik)
                        KeyExtra = $aik + $aid
                    }
                }
            }
        } catch {}
    }

    # ---- v1.6: what Windows Defender itself found, and whether it is healthy ----
    function Find-DefenderDetectionThreats {
        try {
            $names = @{}
            try { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = [string]$t.ThreatName } } catch {}
            $cutoff = (Get-Date).AddDays(-7)
            foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
                try {
                    if ($d.InitialDetectionTime -and ($d.InitialDetectionTime -lt $cutoff)) { continue }
                    $tid = [string]$d.ThreatID
                    $tname = 'threat ' + $tid
                    if ($names.ContainsKey($tid) -and $names[$tid]) { $tname = $names[$tid] }
                    $res = @($d.Resources)
                    $resText = ($res -join '; ')
                    $path = ''
                    foreach ($r in $res) {
                        $m = [regex]::Match([string]$r, '(?i)^file:_(.+)$')
                        if ($m.Success -and (Test-Path -LiteralPath $m.Groups[1].Value -PathType Leaf -ErrorAction SilentlyContinue)) { $path = $m.Groups[1].Value; break }
                    }
                    $sev = 'MEDIUM'
                    if (($null -ne $d.ActionSuccess) -and (-not [bool]$d.ActionSuccess)) { $sev = 'HIGH' }
                    Add-Threat @{
                        Severity = $sev; Category = 'DEFDETECT'
                        Title    = ('Windows Defender detected: {0}' -f $tname)
                        Name     = $tname; ProcId = 0; Path = $path
                        Detail   = ('First seen {0}. Remediation {1}. {2}. Open Windows Security > Protection history.' -f $d.InitialDetectionTime, $(if ($sev -eq 'HIGH') { 'did NOT succeed' } else { 'reported success' }), (Limit-Text $resText 200))
                        KeyExtra = ($tid + '|' + $resText)
                    }
                } catch {}
            }
        } catch {}
    }

    function Find-DefenderHealthThreats {
        try {
            $st = $null
            try { $st = Get-MpComputerStatus -ErrorAction Stop } catch { return }
            if (($null -ne $st.IsTamperProtected) -and (-not [bool]$st.IsTamperProtected)) {
                Add-Threat @{
                    Severity = 'MEDIUM'; Category = 'DEFHEALTH'
                    Title    = 'Defender Tamper Protection is off'
                    Name     = 'tamper-protection'; ProcId = 0; Path = ''
                    Detail   = 'Without Tamper Protection, malware can switch Defender off. Turn it on in Windows Security > Virus and threat protection > Manage settings.'
                    KeyExtra = 'tamper'
                }
            }
            if (($null -ne $st.AntivirusSignatureAge) -and ([int]$st.AntivirusSignatureAge -gt 7)) {
                Add-Threat @{
                    Severity = 'MEDIUM'; Category = 'DEFHEALTH'
                    Title    = 'Defender virus definitions are out of date'
                    Name     = 'defender-definitions'; ProcId = 0; Path = ''
                    Detail   = ('Definitions are {0} days old. Run Windows Update to refresh them.' -f $st.AntivirusSignatureAge)
                    KeyExtra = 'sigage'
                }
            }
            $pref = $null
            try { $pref = Get-MpPreference -ErrorAction Stop } catch {}
            if ($pref -and ($null -ne $pref.MAPSReporting) -and ([int]$pref.MAPSReporting -eq 0)) {
                Add-Threat @{
                    Severity = 'LOW'; Category = 'DEFHEALTH'
                    Title    = 'Defender cloud-delivered protection is off'
                    Name     = 'defender-cloud'; ProcId = 0; Path = ''
                    Detail   = 'Cloud protection catches brand-new malware that definitions do not know yet. Turn it on in Windows Security > Virus and threat protection > Manage settings.'
                    KeyExtra = 'maps'
                }
            }
        } catch {}
    }

    # ---- v1.6: security features that malware likes to switch off ----
    function Find-HardeningThreats {
        try {
            foreach ($fp in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
                try {
                    if ([string]$fp.Enabled -eq 'False') {
                        Add-Threat @{
                            Severity = 'MEDIUM'; Category = 'HARDEN'
                            Title    = ('Windows Firewall is off for the {0} profile' -f $fp.Name)
                            Name     = ('firewall-' + $fp.Name); ProcId = 0; Path = ''
                            Detail   = 'With the firewall off, programs can accept connections from the network without any filter.'
                            KeyExtra = 'fw'
                            Extra    = @{ Type = 'Firewall'; Profile = [string]$fp.Name }
                        }
                    }
                } catch {}
            }
            $lua = $null
            try { $lua = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -ErrorAction Stop } catch {}
            if (($null -ne $lua) -and ([int]$lua -eq 0)) {
                Add-Threat @{
                    Severity = 'HIGH'; Category = 'HARDEN'
                    Title    = 'User Account Control (UAC) is turned off'
                    Name     = 'uac'; ProcId = 0; Path = ''
                    Detail   = 'With UAC off, every program you start runs with full administrator rights without asking.'
                    KeyExtra = 'uac'
                    Extra    = @{ Type = 'Uac' }
                }
            }
        } catch {}
    }

    # ---- v1.6: event logs cleared (a classic way to hide traces) ----
    function Find-LogClearedThreats {
        try {
            $start = (Get-Date).AddHours(-24)
            $sets = @(
                @{ Log = 'Security'; Id = 1102; Label = 'Security' },
                @{ Log = 'System';   Id = 104;  Label = 'System' }
            )
            foreach ($q in $sets) {
                foreach ($ev in @(Get-WinEvent -FilterHashtable @{ LogName = $q.Log; Id = $q.Id; StartTime = $start } -MaxEvents 5 -ErrorAction SilentlyContinue)) {
                    Add-Threat @{
                        Severity = 'MEDIUM'; Category = 'LOGCLEAR'
                        Title    = ('The Windows {0} event log was cleared' -f $q.Label)
                        Name     = ('log-cleared-' + $q.Label); ProcId = 0; Path = ''
                        Detail   = ('Cleared at {0}. If you did not do this yourself, someone may be hiding traces. Check Windows Logs > {1} in Event Viewer.' -f $ev.TimeCreated, $q.Label)
                        KeyExtra = [string]$ev.TimeCreated.Ticks
                    }
                }
            }
        } catch {}
    }

    # ======================================================================
    #  v1.7 real-time helpers (run in background runspaces)
    # ======================================================================
    function Initialize-WatchContext {
        param([hashtable]$Options, [string[]]$TrustEntries)
        if ($Options.ContainsKey('TrustedNames')) {
            $script:TrustedNames = @(@($Options['TrustedNames']) | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ })
        }
        $script:BadHashFile = ''
        if ($Options.ContainsKey('BadHashFile')) { $script:BadHashFile = [string]$Options['BadHashFile'] }
        $script:SkipPaths = @()
        if ($Options.ContainsKey('SkipPaths')) {
            $script:SkipPaths = @(@($Options['SkipPaths']) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        }
        $script:CoreTrust = @{}
        foreach ($entry in $TrustEntries) {
            if (-not $entry) { continue }
            $parts = ([string]$entry).Split("`t")
            $tk = [string]$parts[0]
            if (-not $tk) { continue }
            $th = ''
            if ($parts.Count -gt 1) { $th = [string]$parts[1] }
            $script:CoreTrust[$tk] = $th
        }
        $script:Threats     = New-Object 'System.Collections.Generic.List[object]'
        $script:SeenKeys    = New-Object 'System.Collections.Generic.HashSet[string]'
        $script:FlaggedPids = @{}
    }

    function Invoke-FileWatchScan {
        # Looks at programs and scripts that APPEARED in Downloads / Desktop (or are on a
        # USB drive that was just plugged in) and judges them before you run them.
        param(
            [hashtable]$Options = @{}, [string[]]$TrustEntries = @(),
            [string[]]$Dirs = @(), [string[]]$Drives = @(), [datetime]$Since = [datetime]::MinValue
        )
        Initialize-WatchContext $Options $TrustEntries
        $cands = New-Object 'System.Collections.Generic.List[object]'
        $exe = @('.exe', '.dll', '.scr', '.msi', '.com', '.jar', '.cpl')
        foreach ($d in $Dirs) {
            try {
                if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
                foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -Depth 1 -Force -ErrorAction SilentlyContinue)) {
                    if ($f.LastWriteTime -lt $Since) { continue }
                    if ($script:RecentExts -notcontains $f.Extension.ToLowerInvariant()) { continue }
                    $cands.Add([PSCustomObject]@{ File = $f; Usb = $false })
                }
            } catch {}
        }
        foreach ($root in $Drives) {
            try {
                if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
                $auto = Join-Path $root 'autorun.inf'
                if (Test-Path -LiteralPath $auto -PathType Leaf) {
                    Add-Threat @{
                        Severity = 'MEDIUM'; Category = 'USB'
                        Title    = ('USB drive {0} contains autorun.inf' -f $root)
                        Name     = 'autorun.inf'; ProcId = 0; Path = $auto
                        Detail   = 'autorun.inf is used by USB malware to start a program when the drive is plugged in. Modern Windows ignores it, but a legitimate drive rarely has one.'
                        KeyExtra = 'autorun'
                    }
                }
                $n = 0
                foreach ($f in @(Get-ChildItem -LiteralPath $root -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue)) {
                    if ($n -ge 200) { break }
                    if ($script:RecentExts -notcontains $f.Extension.ToLowerInvariant()) { continue }
                    $cands.Add([PSCustomObject]@{ File = $f; Usb = $true })
                    $n++
                }
            } catch {}
        }
        $done = 0
        foreach ($c in $cands) {
            if ($done -ge 40) { break }
            try {
                $f = $c.File
                $path = [string]$f.FullName
                $lower = $path.ToLowerInvariant()
                if ($script:SkipPaths -contains $lower) { continue }
                if (((Get-Date) - $f.LastWriteTime).TotalSeconds -lt 3) { continue }
                $stamp = ('{0}|{1}|{2}' -f $lower, $f.Length, $f.LastWriteTimeUtc.Ticks)
                if ($script:WatchDone.Contains($stamp)) { continue }
                $locked = $false
                try {
                    $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                    $fs.Close()
                } catch { $locked = $true }
                if ($locked) {
                    # still being downloaded or in use; try again next round, but not forever
                    if (((Get-Date) - $f.LastWriteTime).TotalMinutes -gt 30) { [void]$script:WatchDone.Add($stamp) }
                    continue
                }
                if ($script:WatchDone.Count -gt 20000) { $script:WatchDone.Clear() }
                [void]$script:WatchDone.Add($stamp)
                $done++
                if (($f.Length -le 0) -or ($f.Length -gt 300MB)) { continue }
                $ext = $f.Extension.ToLowerInvariant()
                $name = [System.IO.Path]::GetFileNameWithoutExtension($path)
                $where = 'in the Downloads/Desktop watch'
                if ($c.Usb) { $where = 'on a USB drive' }
                $hash = Get-FileSha256 $path
                $sev = ''
                $title = ''
                $detail = ''
                $bad = Import-BadHashSet $script:BadHashFile
                if ($hash -and $bad -and ($bad.Count -gt 0) -and $bad.Contains($hash)) {
                    $sev = 'HIGH'; $title = ('New file matches your known-bad hash list: {0}' -f $f.Name)
                    $detail = ('Found {0}. SHA-256 {1}. Do not run it.' -f $where, $hash)
                }
                if (-not $sev) {
                    $sig = Get-SigInfo $path
                    if ($sig.Revoked) {
                        $sev = 'HIGH'; $title = ('New file signed with a REVOKED certificate: {0}' -f $f.Name)
                        $detail = ('Found {0}. Signer: {1}. Do not run it.' -f $where, $sig.Signer)
                    } elseif ($sig.Status -eq 'HashMismatch') {
                        $sev = 'MEDIUM'; $title = ('New file with a broken signature (changed after signing): {0}' -f $f.Name)
                        $detail = ('Found {0}. The file was modified after it was signed.' -f $where)
                    }
                }
                if ((-not $sev) -and ($script:ScriptExts -contains $ext)) {
                    $cr = Test-ScriptContent $path
                    if ($cr.Score -ge 2) {
                        $sev = 'MEDIUM'
                        if ($cr.Score -ge 5) { $sev = 'HIGH' }
                        $title = ('New script with suspicious content: {0}' -f $f.Name)
                        $detail = ('Found {0}. Score {1}: {2}' -f $where, $cr.Score, (@($cr.Labels) -join '; '))
                    }
                }
                if ((-not $sev) -and ($exe -contains $ext) -and (Test-IsUntrusted $path)) {
                    $sev = 'LOW'; $title = ('New unsigned program: {0}' -f $f.Name)
                    $detail = ('Found {0}. It has no valid digital signature. Fine if you downloaded it on purpose; check where it came from before running it.' -f $where)
                }
                if ($sev) {
                    Add-Threat @{
                        Severity = $sev; Category = 'NEWFILE'
                        Title    = $title
                        Name     = $name; ProcId = 0; Path = $path
                        Detail   = (Limit-Text $detail 300)
                        KeyExtra = [string]$hash
                    }
                }
            } catch {}
        }
        return @($script:Threats.ToArray())
    }

    function Invoke-ProcStartCheck {
        # Judges processes that were just started (reported by a WMI start event), so a
        # program that runs for a few seconds and disappears is still looked at.
        param([hashtable]$Options = @{}, [string[]]$TrustEntries = @(), [object[]]$Items = @())
        Initialize-WatchContext $Options $TrustEntries
        $script:StartupRows = @()
        $script:CpuPct = @{}
        $procs = New-Object 'System.Collections.Generic.List[object]'
        $by = @{}
        foreach ($it in $Items) {
            try {
                $id = [int]$it.ProcId
                $cim = $null
                try { $cim = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = {0}' -f $id) -ErrorAction Stop } catch {}
                if ($cim -and ([string]$cim.Name -ieq [string]$it.Name)) {
                    $obj = $cim
                } else {
                    $obj = [PSCustomObject]@{
                        Name = [string]$it.Name; ProcessId = $id; ParentProcessId = [int]$it.ParentId
                        ExecutablePath = ''; CommandLine = ''; CreationDate = $null
                        WorkingSetSize = 0; KernelModeTime = 0; UserModeTime = 0
                    }
                }
                $by[$id] = $obj
                $procs.Add($obj)
                $ppid = [int]$obj.ParentProcessId
                if (($ppid -gt 0) -and (-not $by.ContainsKey($ppid))) {
                    $par = $null
                    try { $par = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = {0}' -f $ppid) -ErrorAction Stop } catch {}
                    if ($par) { $by[$ppid] = $par }
                }
            } catch {}
        }
        $script:Procs = @($procs.ToArray())
        $script:ByPid = $by
        Find-NameThreats
        Find-ParentChildThreats
        Find-PathThreats
        Find-LiveCommandThreats
        Find-HashThreats
        Find-ScriptContentThreats
        return @($script:Threats.ToArray())
    }

    function Update-HashFeed {
        # Optional, off by default. Downloads the public "recent" malware SHA-256 list of
        # abuse.ch MalwareBazaar with YOUR free Auth-Key and merges it into
        # badhashes_feed.txt. Only a list of hashes is downloaded; nothing about your PC
        # is sent. Nothing from the download is ever executed.
        param([string]$KeyFile, [string]$FeedFile)
        $r = [PSCustomObject]@{ Ok = $false; Added = 0; Total = 0; Message = '' }
        $key = ''
        try {
            if (-not (Test-Path -LiteralPath $KeyFile -PathType Leaf)) { $r.Message = 'No Auth-Key saved yet.'; return $r }
            $key = ([string](Get-Content -LiteralPath $KeyFile -Raw -Encoding UTF8)).Trim()
            if ($key -notmatch '^[A-Za-z0-9_\-]{8,128}$') { $r.Message = 'The saved Auth-Key does not look valid.'; return $r }
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $url = 'https://mb-api.abuse.ch/v2/files/exports/' + $key + '/recent.csv'
            $resp = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
            $text = [string]$resp.Content
            if ($text.Length -gt 41943040) { $r.Message = 'The download was unexpectedly large and was ignored.'; return $r }
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            $all = New-Object 'System.Collections.Generic.List[string]'
            if (Test-Path -LiteralPath $FeedFile -PathType Leaf) {
                foreach ($line in @(Get-Content -LiteralPath $FeedFile -Encoding UTF8 -ErrorAction SilentlyContinue)) {
                    $l = ([string]$line).Trim().ToLowerInvariant()
                    if (($l -match '^[a-f0-9]{64}$') -and $set.Add($l)) { $all.Add($l) }
                }
            }
            $added = 0
            foreach ($m in [regex]::Matches($text, '(?i)(?<![A-Za-z0-9])([a-f0-9]{64})(?![A-Za-z0-9])')) {
                $h = $m.Groups[1].Value.ToLowerInvariant()
                if ($set.Add($h)) { $all.Add($h); $added++ }
            }
            if (($added -eq 0) -and ($all.Count -eq 0)) { $r.Message = 'The download contained no SHA-256 hashes (wrong key or format change?).'; return $r }
            $max = 100000
            $out = $all
            if ($all.Count -gt $max) { $out = $all.GetRange($all.Count - $max, $max) }
            $tmp = $FeedFile + '.tmp'
            Set-Content -LiteralPath $tmp -Value $out.ToArray() -Encoding ASCII -ErrorAction Stop
            Move-Item -LiteralPath $tmp -Destination $FeedFile -Force -ErrorAction Stop
            $r.Ok = $true; $r.Added = $added; $r.Total = $out.Count; $r.Message = 'OK'
        } catch {
            $msg = [string]$_.Exception.Message
            if ($key) { $msg = $msg.Replace($key, '***') }
            $r.Message = $msg
        }
        return $r
    }

    function Get-ProcessRows {
        $rows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($p in $script:Procs) {
            try {
                $id = [int]$p.ProcessId
                $cpu = 0.0
                if ($script:CpuPct.ContainsKey($id)) { $cpu = [double]$script:CpuPct[$id] }
                $path = [string]$p.ExecutablePath
                $sig = ''
                if ($path) {
                    $ck = $path.ToLowerInvariant()
                    if ($script:SigCache.ContainsKey($ck)) {
                        $sig = [string]$script:SigCache[$ck].Status
                    } elseif (Test-WindowsPath $path) {
                        $sig = 'Windows'
                    }
                }
                $rows.Add([PSCustomObject]@{
                    Name = (Get-ProcName $p); ProcId = $id; Cpu = $cpu
                    RamMb = [Math]::Round(([double]$p.WorkingSetSize) / 1MB, 1)
                    Signature = $sig; Path = $path
                })
            } catch {}
        }
        return @($rows.ToArray() | Sort-Object @{ Expression = 'Cpu'; Descending = $true }, @{ Expression = 'RamMb'; Descending = $true })
    }

    function Get-DefenderLine {
        try {
            $s = Get-MpComputerStatus -ErrorAction Stop
            $rt = 'off'
            if ($s.RealTimeProtectionEnabled) { $rt = 'on' }
            return ('Windows Defender real-time protection is {0}. Definitions updated {1:yyyy-MM-dd}.' -f $rt, $s.AntivirusSignatureLastUpdated)
        } catch {
            return 'Windows Defender status is unavailable (another antivirus may be active).'
        }
    }

    function Find-RecentFiles {
        param([int]$Minutes = 60, [bool]$OnlyPrograms = $true)
        $cutoff = (Get-Date).AddMinutes(-$Minutes)
        $targets = @(
            @{ Path = $env:TEMP; Depth = 4 },
            @{ Path = (Join-Path $env:SystemRoot 'Temp'); Depth = 3 },
            @{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Depth = 4 },
            @{ Path = (Join-Path $env:USERPROFILE 'Desktop'); Depth = 3 },
            @{ Path = (Join-Path $env:USERPROFILE 'Documents'); Depth = 2 },
            @{ Path = $env:APPDATA; Depth = 3 },
            @{ Path = $env:LOCALAPPDATA; Depth = 2 },
            @{ Path = $env:PUBLIC; Depth = 3 },
            @{ Path = $env:ProgramData; Depth = 3 }
        )
        $skipPattern = '(?i)\\(Cache|Code Cache|GPUCache|ShaderCache|GrShaderCache|DawnCache|Service Worker|CacheStorage|INetCache|WebCache|Crashpad|IndexedDB|Local Storage|blob_storage|node_modules|\.git|Packages|WinGet|Notifications|Caches|WER|Recent|AutomaticDestinations|CustomDestinations|Temporary Internet Files|MeshSecurityMonitor)\\'
        $found = New-Object 'System.Collections.Generic.List[object]'
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($t in $targets) {
            if (-not $t.Path) { continue }
            if (-not (Test-Path -LiteralPath $t.Path)) { continue }
            $files = Get-ChildItem -LiteralPath $t.Path -File -Recurse -Depth $t.Depth -Force -ErrorAction SilentlyContinue
            foreach ($f in $files) {
                try {
                    if ($f.CreationTime -lt $cutoff) { continue }
                    if ($f.FullName -match $skipPattern) { continue }
                    if ($OnlyPrograms -and ($script:RecentExts -notcontains $f.Extension.ToLowerInvariant())) { continue }
                    if ($seen.Add($f.FullName.ToLowerInvariant())) {
                        $found.Add([PSCustomObject]@{
                            Created = $f.CreationTime; SizeText = (Format-Size $f.Length)
                            Name = $f.Name; Path = $f.FullName
                        })
                    }
                } catch {}
            }
        }
        return @($found.ToArray() | Sort-Object Created -Descending | Select-Object -First 200)
    }

    function Invoke-CoreScan {
        param([hashtable]$Options = @{}, [string[]]$TrustEntries = @())
        $script:CpuThreshold = 70
        if ($Options.ContainsKey('CpuThreshold')) { $script:CpuThreshold = [int]$Options['CpuThreshold'] }
        if ($Options.ContainsKey('TrustedNames')) {
            $script:TrustedNames = @(@($Options['TrustedNames']) | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ })
        }
        $script:LogonThreshold = 5
        if ($Options.ContainsKey('LogonThreshold')) { $script:LogonThreshold = [int]$Options['LogonThreshold'] }
        $script:On = @{
            Defender = $true; Accounts = $true; Rdp = $true; Logons = $true
            RevokedCert = $true; Integrity = $true; Rootkit = $true; LiveCommand = $true; WmiPersist = $true
            Persist = $true; DefDetect = $true; Harden = $true; LogClear = $true
        }
        foreach ($wk in @('Defender', 'Accounts', 'Rdp', 'Logons', 'RevokedCert', 'Integrity', 'Rootkit', 'LiveCommand', 'WmiPersist', 'Persist', 'DefDetect', 'Harden', 'LogClear')) {
            if ($Options.ContainsKey('Watch' + $wk)) { $script:On[$wk] = [bool]$Options['Watch' + $wk] }
        }
        $script:BaselineFile = ''
        if ($Options.ContainsKey('BaselineFile')) { $script:BaselineFile = [string]$Options['BaselineFile'] }
        $script:BadHashFile = ''
        if ($Options.ContainsKey('BadHashFile')) { $script:BadHashFile = [string]$Options['BadHashFile'] }
        $script:SkipPaths = @()
        if ($Options.ContainsKey('SkipPaths')) {
            $script:SkipPaths = @(@($Options['SkipPaths']) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        }
        # Remember whether a baseline already existed BEFORE this scan, so we know
        # whether we are about to capture it for the very first time. Whatever is
        # captured on that first pass gets shown to the user as a review item
        # instead of being silently accepted as "normal" forever.
        $script:BaselineIsFirstRun = -not ($script:BaselineFile -and (Test-Path -LiteralPath $script:BaselineFile))
        $script:Baseline = Import-Baseline $script:BaselineFile
        $script:BaselineDirty = $false
        $script:CoreTrust = @{}
        foreach ($entry in $TrustEntries) {
            if (-not $entry) { continue }
            $parts = ([string]$entry).Split("`t")
            $tk = [string]$parts[0]
            if (-not $tk) { continue }
            $th = ''
            if ($parts.Count -gt 1) { $th = [string]$parts[1] }
            $script:CoreTrust[$tk] = $th
        }
        $script:ScanCount++
        $script:TwicePrev = $script:TwiceCur
        $script:TwiceCur  = New-Object 'System.Collections.Generic.HashSet[string]'
        $script:Threats     = New-Object 'System.Collections.Generic.List[object]'
        $script:SeenKeys    = New-Object 'System.Collections.Generic.HashSet[string]'
        $script:FlaggedPids = @{}
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Update-ProcessSnapshot
        Update-NetworkSnapshot
        Update-StartupSnapshot
        Find-NameThreats
        Find-ParentChildThreats
        Find-NetworkThreats
        Find-CpuThreats
        Find-PathThreats
        Find-HostsThreats
        Find-StartupThreats
        Find-ScriptContentThreats
        Find-HashThreats
        Find-UnsignedThreats
        if ($script:On['Defender'])    { Find-DefenderThreats }
        if ($script:On['Accounts'])    { Find-AccountThreats }
        if ($script:On['Rdp'])         { Find-RdpThreats }
        Find-BaselineReviewThreats
        if ($script:On['Logons'])      { Find-LogonThreats }
        if ($script:On['RevokedCert']) { Find-RevokedCertThreats; Find-CertQualityThreats }
        if ($script:On['Integrity'])   { Find-ProcessIntegrityThreats }
        if ($script:On['Rootkit'])     { Find-RootkitThreats }
        if ($script:On['LiveCommand']) { Find-LiveCommandThreats }
        if ($script:On['WmiPersist'])  { Find-WmiPersistenceThreats }
        if ($script:On['Persist'])     { Find-ServiceThreats; Find-LogonPersistenceThreats }
        if ($script:On['DefDetect'])   { Find-DefenderDetectionThreats; Find-DefenderHealthThreats }
        if ($script:On['Harden'])      { Find-HardeningThreats }
        if ($script:On['LogClear'])    { Find-LogClearedThreats }
        if ($script:BaselineDirty -and $script:BaselineFile) {
            Save-Baseline $script:BaselineFile
            $script:BaselineDirty = $false
        }
        $procRows = Get-ProcessRows
        $defender = Get-DefenderLine
        $sw.Stop()
        return [PSCustomObject]@{
            Threats   = @($script:Threats.ToArray())
            Processes = $procRows
            Network   = $script:NetRows
            Startup   = $script:StartupRows
            Defender  = $defender
            Ms        = $sw.ElapsedMilliseconds
            Count     = $script:ScanCount
        }
    }
}

# Make the helpers (Test-WindowsPath, Get-SigInfo, Format-Size ...) available to the UI thread too
. $script:CoreScript

# ----------------------------------------------------------------------
#  3. APP STATE + STORAGE
# ----------------------------------------------------------------------
$script:AppName    = 'Mesh Security Monitor'
$script:AppVersion = '1.7'

$script:AutoOn     = $true
$script:Interval   = 20
$script:SafeMode   = $false
$script:Scanning   = $false
$script:NextScan   = Get-Date
$script:Pending    = New-Object 'System.Collections.Generic.List[object]'
$script:Alerted    = New-Object 'System.Collections.Generic.HashSet[string]'
$script:AutoBlocked = New-Object 'System.Collections.Generic.HashSet[string]'
$script:UiFindings = @()
$script:UiProcs    = @()
$script:UiNet      = @()
$script:UiStartup  = @()
$script:UiRecent   = @()
$script:NetCutNames = @()
$script:DefenderBusy = $false
$script:RecentBusy = $false
$script:RecentIdx  = 1
$script:RecentMinutes = @(15, 60, 360, 1440)
$script:RecentLabels  = @('15 minutes', '1 hour', '6 hours', '24 hours')
$script:RecentPrograms = $true
$script:LogMode    = 'events'
$script:Notify     = $null
$script:UI         = @{}
$script:Window     = $null
$script:BrushConv  = $null

# v1.1 settings and state
$script:WatchDefender  = $true
$script:WatchAccounts  = $true
$script:WatchRdp       = $true
$script:WatchLogons    = $true
$script:LogonLimit     = 5
$script:CpuLimit       = 70
$script:QuietMode      = $true
$script:PauseInGames   = $true
$script:GameActive     = $false
$script:TrayOnClose    = $true
$script:DefaultTrusted = @('signalrgb', 'crashpad_handler', 'memreduct')
$script:TrustedList    = @($script:DefaultTrusted)
$script:TrustMap       = @{}
$script:History        = New-Object 'System.Collections.Generic.List[object]'
$script:Suppressed     = New-Object 'System.Collections.Generic.List[string]'
$script:NextQuietCheck = Get-Date
$script:QuietActive    = $false
$script:Exiting        = $false
$script:TrayTipShown   = $false
$script:App            = $null
$script:MaxLogBytes    = 1048576

$script:DataDir         = Join-Path $env:ProgramData 'MeshSecurityMonitor'
$script:QuarantineDir   = Join-Path $script:DataDir 'Quarantine'
$script:QuarantineIndex = Join-Path $script:DataDir 'quarantine.csv'
$script:IgnoreFile      = Join-Path $script:DataDir 'trusted.txt'
$script:SettingsFile    = Join-Path $script:DataDir 'settings.json'
$script:BaselineFile    = Join-Path $script:DataDir 'baseline.json'
$script:ActionLog       = Join-Path $script:DataDir 'actions.log'
$script:EventLog        = Join-Path $script:DataDir 'events.log'
$script:BadHashFile     = Join-Path $script:DataDir 'badhashes.txt'
$script:FeedFile        = Join-Path $script:DataDir 'badhashes_feed.txt'
$script:FeedKeyFile     = Join-Path $script:DataDir 'feed_key.txt'
$script:CanaryFile      = Join-Path $script:DataDir 'canary.json'

# v1.7 real-time protection state
$script:WatchFiles     = $true
$script:WatchCanary    = $true
$script:WatchProcStart = $true
$script:HashFeed       = $false
$script:FeedStamp      = ''
$script:WatchSince     = Get-Date
$script:WatchFound     = @{}
$script:ScanFindings   = @()
$script:WatchBusy      = $false
$script:NextWatch      = Get-Date
$script:SeenDrives     = New-Object 'System.Collections.Generic.HashSet[string]'
$script:ProcBusy       = $false
$script:ProcQueue      = New-Object 'System.Collections.Generic.List[object]'
$script:NextProc       = Get-Date
$script:ProcSubscribed = $false
$script:Canaries       = @{}
$script:NextCanary     = Get-Date
$script:FeedBusy       = $false
$script:NextFeed       = Get-Date
$script:WatchErrLogged = @{}
$script:ProcNoise      = @('conhost.exe', 'wmiprvse.exe', 'dllhost.exe', 'backgroundtaskhost.exe', 'runtimebroker.exe', 'searchprotocolhost.exe', 'searchfilterhost.exe', 'audiodg.exe', 'smartscreen.exe', 'taskhostw.exe', 'werfault.exe', 'sihost.exe')

$script:Desktop = [Environment]::GetFolderPath('Desktop')
if ([string]::IsNullOrWhiteSpace($script:Desktop)) { $script:Desktop = $env:USERPROFILE }

# Protected Windows processes that must never be killed
$script:CriticalProcesses = @(
    'System', 'Idle', 'System Idle Process', 'Registry', 'smss', 'csrss', 'wininit',
    'winlogon', 'services', 'lsass', 'lsm', 'svchost', 'dwm', 'fontdrvhost', 'Memory Compression'
)

function Initialize-Storage {
    try { New-Item -ItemType Directory -Force -Path $script:QuarantineDir -ErrorAction Stop | Out-Null } catch {}
    try {
        if (-not (Test-Path -LiteralPath $script:BadHashFile)) {
            Set-Content -LiteralPath $script:BadHashFile -Encoding UTF8 -Value @(
                '# Known-bad files: one SHA-256 per line (64 hex characters).',
                '# A running program whose SHA-256 is listed here is reported as HIGH.',
                '# Lines starting with # are ignored. Nothing is hashed while this list is empty.'
            )
        }
    } catch {}
    Limit-LogFile $script:ActionLog
    Limit-LogFile $script:EventLog
}

function Get-SettingBool {
    param($Obj, [string]$Name, [bool]$Default)
    $p = $Obj.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { return $Default }
    return [bool]$p.Value
}

function Import-Settings {
    try {
        if (Test-Path -LiteralPath $script:SettingsFile) {
            $s = Get-Content -LiteralPath $script:SettingsFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $script:AutoOn        = Get-SettingBool $s 'AutoOn' $script:AutoOn
            $script:SafeMode      = Get-SettingBool $s 'SafeMode' $script:SafeMode
            $script:WatchDefender = Get-SettingBool $s 'WatchDefender' $script:WatchDefender
            $script:WatchAccounts = Get-SettingBool $s 'WatchAccounts' $script:WatchAccounts
            $script:WatchRdp      = Get-SettingBool $s 'WatchRdp' $script:WatchRdp
            $script:WatchLogons   = Get-SettingBool $s 'WatchLogons' $script:WatchLogons
            $script:QuietMode     = Get-SettingBool $s 'QuietMode' $script:QuietMode
            $script:PauseInGames  = Get-SettingBool $s 'PauseInGames' $script:PauseInGames
            $script:TrayOnClose   = Get-SettingBool $s 'TrayOnClose' $script:TrayOnClose
            $script:WatchFiles     = Get-SettingBool $s 'WatchFiles' $script:WatchFiles
            $script:WatchCanary    = Get-SettingBool $s 'WatchCanary' $script:WatchCanary
            $script:WatchProcStart = Get-SettingBool $s 'WatchProcStart' $script:WatchProcStart
            $script:HashFeed       = Get-SettingBool $s 'HashFeed' $script:HashFeed
            $fs = $s.PSObject.Properties['FeedStamp']
            if ($fs -and $fs.Value) { $script:FeedStamp = [string]$fs.Value }
            if ($s.Interval) {
                $i = [int]$s.Interval
                if (@(10, 20, 30, 60) -contains $i) { $script:Interval = $i }
            }
            if ($s.LogonLimit) {
                $n = [int]$s.LogonLimit
                if (@(3, 5, 10, 20) -contains $n) { $script:LogonLimit = $n }
            }
            if ($s.CpuLimit) {
                $n = [int]$s.CpuLimit
                if (@(50, 70, 85, 95) -contains $n) { $script:CpuLimit = $n }
            }
            $tn = $s.PSObject.Properties['TrustedNames']
            if ($tn -and $null -ne $tn.Value) {
                $script:TrustedList = @(@($tn.Value) | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
            }
        }
    } catch {}
}

function Save-Settings {
    try {
        $obj = @{
            AutoOn        = $script:AutoOn
            Interval      = $script:Interval
            SafeMode      = $script:SafeMode
            WatchDefender = $script:WatchDefender
            WatchAccounts = $script:WatchAccounts
            WatchRdp      = $script:WatchRdp
            WatchLogons   = $script:WatchLogons
            LogonLimit    = $script:LogonLimit
            CpuLimit      = $script:CpuLimit
            QuietMode     = $script:QuietMode
            PauseInGames  = $script:PauseInGames
            TrayOnClose   = $script:TrayOnClose
            WatchFiles     = $script:WatchFiles
            WatchCanary    = $script:WatchCanary
            WatchProcStart = $script:WatchProcStart
            HashFeed       = $script:HashFeed
            FeedStamp      = $script:FeedStamp
            TrustedNames  = @($script:TrustedList)
        }
        ($obj | ConvertTo-Json) | Set-Content -LiteralPath $script:SettingsFile -Encoding UTF8
    } catch {}
}

# trusted.txt: one entry per line, "key<TAB>sha256". Later lines override earlier ones.
function Import-IgnoreList {
    try {
        if (Test-Path -LiteralPath $script:IgnoreFile) {
            foreach ($line in (Get-Content -LiteralPath $script:IgnoreFile -Encoding UTF8)) {
                $raw = [string]$line
                if (-not $raw.Trim()) { continue }
                $parts = $raw.Split("`t")
                $k = $parts[0].Trim().ToLowerInvariant()
                $h = ''
                if ($parts.Count -gt 1) { $h = $parts[1].Trim().ToLowerInvariant() }
                if ($k) { $script:TrustMap[$k] = $h }
            }
        }
    } catch {}
}

function Add-IgnoreKey {
    param([string]$Key, [string]$Hash = '')
    if ([string]::IsNullOrWhiteSpace($Key)) { return }
    $k = $Key.ToLowerInvariant()
    $h = $Hash.ToLowerInvariant()
    $script:TrustMap[$k] = $h
    try { Add-Content -LiteralPath $script:IgnoreFile -Value ($k + "`t" + $h) -Encoding UTF8 -ErrorAction Stop } catch {}
}

# ----------------------------------------------------------------------
#  4. LOGGING, NOTIFICATIONS, SMALL UI HELPERS
# ----------------------------------------------------------------------
function Write-Log {
    param([string]$Text, [string]$Level = 'INFO')
    try {
        $line = '[{0}] {1,-5} {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Text
        $tb = $script:UI.txtActivity
        if ($tb) {
            $tb.AppendText($line + [Environment]::NewLine)
            if ($tb.Text.Length -gt 30000) { $tb.Text = $tb.Text.Substring($tb.Text.Length - 20000) }
            $tb.ScrollToEnd()
        }
    } catch {}
}

function Write-ActionLog {
    param([string]$Text)
    try {
        Add-Content -LiteralPath $script:ActionLog -Value ('{0} | {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Text) -Encoding UTF8 -ErrorAction Stop
        Limit-LogFile $script:ActionLog
    } catch {}
    Write-Log $Text 'DONE'
}

function Write-EventFile {
    param([string]$Text)
    try {
        Add-Content -LiteralPath $script:EventLog -Value ('{0} | {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Text) -Encoding UTF8 -ErrorAction Stop
        Limit-LogFile $script:EventLog
    } catch {}
}

function New-Brush {
    param([string]$Hex)
    if ($null -eq $script:BrushConv) { $script:BrushConv = New-Object System.Windows.Media.BrushConverter }
    return $script:BrushConv.ConvertFromString($Hex)
}

function Invoke-Safe {
    param([scriptblock]$Block)
    try { & $Block } catch { Write-Log ('Unexpected error: ' + $_.Exception.Message) 'ERROR' }
}

function Confirm-Box {
    param([string]$Text, [string]$Title = 'Mesh Security Monitor')
    $r = [System.Windows.MessageBox]::Show($script:Window, $Text, $Title, [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning)
    return ($r -eq [System.Windows.MessageBoxResult]::Yes)
}

function Initialize-Notifier {
    try {
        $script:Notify = New-Object System.Windows.Forms.NotifyIcon
        try { $script:Notify.Icon = [System.Drawing.SystemIcons]::Shield } catch { $script:Notify.Icon = [System.Drawing.SystemIcons]::Warning }
        $script:Notify.Text = 'Mesh Security Monitor'
        $menu = New-Object System.Windows.Forms.ContextMenuStrip
        $miOpen = $menu.Items.Add('Open Mesh Security Monitor')
        $miScan = $menu.Items.Add('Scan now')
        [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
        $miExit = $menu.Items.Add('Exit completely')
        $miOpen.Add_Click({ Invoke-Safe { Show-MainWindow } })
        $miScan.Add_Click({ Invoke-Safe { Start-Scan } })
        $miExit.Add_Click({ Invoke-Safe { Exit-App } })
        $script:Notify.ContextMenuStrip = $menu
        $script:Notify.Add_DoubleClick({ Invoke-Safe { Show-MainWindow } })
        $script:Notify.Add_BalloonTipClicked({ Invoke-Safe { Show-MainWindow } })
        $script:Notify.Visible = $true
    } catch {
        $script:Notify = $null
    }
}

function Send-Notification {
    param([string]$Title, [string]$Message)
    try { [System.Media.SystemSounds]::Exclamation.Play() } catch {}
    try {
        if ($script:Notify) {
            $script:Notify.ShowBalloonTip(8000, $Title, $Message, [System.Windows.Forms.ToolTipIcon]::Warning)
        }
    } catch {}
}

function Stop-Notifier {
    try {
        if ($script:Notify) {
            $script:Notify.Visible = $false
            $script:Notify.Dispose()
            $script:Notify = $null
        }
    } catch {}
}

function Show-TextWindow {
    param([string]$Title, [string]$Text)
    $w = New-Object System.Windows.Window
    $w.Title = $Title
    $w.Width = 820
    $w.Height = 520
    $w.Owner = $script:Window
    $w.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterOwner
    $w.Background = (New-Brush '#0A0E17')
    $tb = New-Object System.Windows.Controls.TextBox
    $tb.Text = $Text
    $tb.IsReadOnly = $true
    $tb.FontFamily = New-Object System.Windows.Media.FontFamily('Cascadia Mono, Consolas')
    $tb.FontSize = 12
    $tb.Background = (New-Brush '#0D1320')
    $tb.Foreground = (New-Brush '#E8EEF7')
    $tb.BorderThickness = New-Object System.Windows.Thickness(0)
    $tb.Padding = New-Object System.Windows.Thickness(16)
    $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
    $tb.VerticalScrollBarVisibility = [System.Windows.Controls.ScrollBarVisibility]::Auto
    $w.Content = $tb
    [void]$w.ShowDialog()
}

# ----------------------------------------------------------------------
#  4b. QUIET MODE, TRAY, TREND CHART, SETTINGS VIEW, LOG SIZE LIMIT
# ----------------------------------------------------------------------
function Initialize-Native {
    try {
        if ('MeshNative' -as [type]) { return }
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MeshNative {
    [DllImport("shell32.dll")]
    public static extern int SHQueryUserNotificationState(out int state);
}
'@
    } catch {}
}

# True while a full-screen app (game, video, presentation) is running, or Focus assist is on
function Test-FullScreenBusy {
    try {
        $state = 0
        $hr = [MeshNative]::SHQueryUserNotificationState([ref]$state)
        if ($hr -ne 0) { return $false }
        return (@(2, 3, 4, 6) -contains [int]$state)
    } catch {
        return $false
    }
}

# True only for a real full-screen app (game, video, presentation); Focus assist alone does not count
function Test-GameRunning {
    try {
        $state = 0
        $hr = [MeshNative]::SHQueryUserNotificationState([ref]$state)
        if ($hr -ne 0) { return $false }
        return (@(2, 3, 4) -contains [int]$state)
    } catch {
        return $false
    }
}

function Test-QuietNow {
    if (-not $script:QuietMode) { return $false }
    return (Test-FullScreenBusy)
}

function Show-MainWindow {
    try {
        $script:Window.Show()
        if ($script:Window.WindowState -eq [System.Windows.WindowState]::Minimized) {
            $script:Window.WindowState = [System.Windows.WindowState]::Normal
        }
        [void]$script:Window.Activate()
        $script:Window.Topmost = $true
        $script:Window.Topmost = $false
    } catch {}
}

# Start with Windows: a scheduled task that runs at sign-in with admin rights (no UAC prompt).
# The script is copied to Program Files (admin-write only) so a normal user cannot swap it.
$script:AutoTaskName  = 'MeshSecurityMonitor'
$script:InstallDir    = Join-Path $env:ProgramFiles 'MeshSecurityMonitor'
$script:InstalledFile = Join-Path $script:InstallDir 'MeshSecurityMonitor.ps1'

function Test-AutostartOn {
    try { return [bool](Get-ScheduledTask -TaskName $script:AutoTaskName -ErrorAction Stop) } catch { return $false }
}

# Returns '' on success, or an error message.
function Set-Autostart {
    param([bool]$On)
    try {
        if ($On) {
            $src = $script:SelfPath
            if ((-not $src) -or (-not (Test-Path -LiteralPath $src))) {
                return 'Start with Windows needs the script to be run from a saved .ps1 file.'
            }
            if (-not (Test-Path -LiteralPath $script:InstallDir)) { [void](New-Item -ItemType Directory -Path $script:InstallDir -Force -ErrorAction Stop) }
            if ($src -ne $script:InstalledFile) { Copy-Item -LiteralPath $src -Destination $script:InstalledFile -Force -ErrorAction Stop }
            $arg = ('-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "{0}" -Detached' -f $script:InstalledFile)
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
            $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
            $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
            $trigger.Delay = 'PT20S'
            $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
            [void](Register-ScheduledTask -TaskName $script:AutoTaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Starts Mesh Security Monitor in the system tray when you sign in.' -Force -ErrorAction Stop)
        } else {
            Unregister-ScheduledTask -TaskName $script:AutoTaskName -Confirm:$false -ErrorAction Stop
        }
        return ''
    } catch {
        return $_.Exception.Message
    }
}

function Exit-App {
    $script:Exiting = $true
    try { $script:Window.Close() } catch {}
}

function Limit-LogFile {
    param([string]$Path)
    try {
        $fi = New-Object -TypeName System.IO.FileInfo -ArgumentList $Path
        if ((-not $fi.Exists) -or ($fi.Length -le $script:MaxLogBytes)) { return }
        $all = @(Get-Content -LiteralPath $Path -Encoding UTF8)
        $keep = New-Object 'System.Collections.Generic.List[string]'
        $bytes = 0
        $limit = [int]($script:MaxLogBytes / 2)
        for ($i = $all.Count - 1; $i -ge 0; $i--) {
            $bytes += ([string]$all[$i]).Length + 2
            if ($bytes -gt $limit) { break }
            $keep.Add([string]$all[$i])
        }
        $keep.Reverse()
        Set-Content -LiteralPath $Path -Value $keep.ToArray() -Encoding UTF8
    } catch {}
}

function Add-TrendPoint {
    param([int]$High, [int]$Med)
    $script:History.Add([PSCustomObject]@{ High = $High; Med = $Med })
    while ($script:History.Count -gt 40) { $script:History.RemoveAt(0) }
}

function Update-TrendChart {
    $cv = $script:UI.canTrend
    if (-not $cv) { return }
    $cv.Children.Clear()
    $hist = @($script:History.ToArray())
    $max = 1
    foreach ($h in $hist) {
        if (($h.High + $h.Med) -gt $max) { $max = $h.High + $h.Med }
    }
    $i = 0
    foreach ($h in $hist) {
        $v = [int]($h.High + $h.Med)
        if ($v -le 0) { $barH = 2 } else { $barH = [Math]::Max(5, [Math]::Round(26 * $v / $max)) }
        $color = '#2A3A52'
        if ($h.High -gt 0) { $color = '#FF5470' } elseif ($h.Med -gt 0) { $color = '#F5B942' }
        $r = New-Object System.Windows.Shapes.Rectangle
        $r.Width = 5
        $r.Height = $barH
        $r.Fill = (New-Brush $color)
        $r.ToolTip = ('{0} high, {1} medium' -f $h.High, $h.Med)
        [System.Windows.Controls.Canvas]::SetLeft($r, $i * 6)
        [System.Windows.Controls.Canvas]::SetTop($r, 30 - $barH)
        [void]$cv.Children.Add($r)
        $i++
    }
    $script:UI.txtTrend.Text = ('Alerts per scan (last {0})' -f $hist.Count)
}

function Set-ToggleText {
    param($Button, [string]$Label, [bool]$On)
    if ($On) { $Button.Content = ('{0}: on' -f $Label) } else { $Button.Content = ('{0}: off' -f $Label) }
    Set-ToggleStyle $Button $On
}

function Update-SettingsView {
    $ui = $script:UI
    Set-ToggleText $ui.btnSetDefender 'Defender exclusions watch' $script:WatchDefender
    Set-ToggleText $ui.btnSetAccounts 'Accounts and admins watch' $script:WatchAccounts
    Set-ToggleText $ui.btnSetRdp 'Remote Desktop watch' $script:WatchRdp
    Set-ToggleText $ui.btnSetLogons 'Failed sign-in watch' $script:WatchLogons
    $ui.btnSetLogonLimit.Content = ('Alert after {0} failed sign-ins' -f $script:LogonLimit)
    $ui.btnSetCpu.Content = ('High CPU alert at {0}%' -f $script:CpuLimit)
    Set-ToggleText $ui.btnSetQuiet 'Quiet mode in full screen' $script:QuietMode
    Set-ToggleText $ui.btnSetPause 'Pause scans in full screen' $script:PauseInGames
    Set-ToggleText $ui.btnSetTray 'Close button hides to tray' $script:TrayOnClose
    Set-ToggleText $ui.btnSetAutostart 'Start with Windows' (Test-AutostartOn)
    Set-ToggleText $ui.btnSetFiles 'Watch new downloads and USB drives' $script:WatchFiles
    Set-ToggleText $ui.btnSetProcWatch 'Process start watch' $script:WatchProcStart
    Set-ToggleText $ui.btnSetCanary 'Ransomware canary files' $script:WatchCanary
    Set-ToggleText $ui.btnSetFeed 'Hash list auto-update' $script:HashFeed
    $feedInfo = 'Hash list: not downloaded yet.'
    try {
        if (Test-Path -LiteralPath $script:FeedFile -PathType Leaf) {
            $feedInfo = ('Hash list: about {0} hashes, last updated {1}.' -f [int]((Get-Item -LiteralPath $script:FeedFile).Length / 65), $script:FeedStamp)
        }
    } catch {}
    if (Test-Path -LiteralPath $script:FeedKeyFile -PathType Leaf) { $feedInfo += ' An Auth-Key is saved.' } else { $feedInfo += ' No Auth-Key saved.' }
    $ui.txtFeedInfo.Text = $feedInfo
    $ui.lstTrusted.ItemsSource = $null
    $ui.lstTrusted.ItemsSource = @($script:TrustedList)
}

function Get-ScanOptions {
    return @{
        CpuThreshold   = $script:CpuLimit
        TrustedNames   = @($script:TrustedList)
        BaselineFile   = $script:BaselineFile
        WatchDefender  = $script:WatchDefender
        WatchAccounts  = $script:WatchAccounts
        WatchRdp       = $script:WatchRdp
        WatchLogons    = $script:WatchLogons
        LogonThreshold = $script:LogonLimit
        BadHashFile    = $script:BadHashFile
        SkipPaths      = @($script:SelfPath, $script:InstalledFile)
    }
}

# ----------------------------------------------------------------------
#  5. ACTIONS (all started by a button press)
# ----------------------------------------------------------------------
function Test-CriticalProcess {
    param([string]$Name, [string]$Path)
    if ($script:CriticalProcesses -notcontains $Name) { return $false }
    if ([string]::IsNullOrWhiteSpace($Path)) { return $true }
    $sys32 = (Join-Path $env:SystemRoot 'System32') + '\'
    return $Path.StartsWith($sys32, [System.StringComparison]::OrdinalIgnoreCase)
}

function Stop-ThreatProcess {
    param($Threat, [switch]$SingleOnly)
    $targets = New-Object 'System.Collections.Generic.List[object]'
    $usePath = ((-not $SingleOnly) -and $Threat.Path -and (Test-Path -LiteralPath $Threat.Path -PathType Leaf) -and (-not (Test-WindowsPath $Threat.Path)))
    $live = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    if ($usePath) {
        foreach ($p in $live) {
            if ($p.ExecutablePath -and ([string]$p.ExecutablePath -ieq [string]$Threat.Path)) { $targets.Add($p) }
        }
    } elseif ($Threat.ProcId -gt 0) {
        foreach ($p in $live) {
            if ([int]$p.ProcessId -eq [int]$Threat.ProcId) { $targets.Add($p) }
        }
    }
    if ($targets.Count -eq 0) {
        Write-Log 'No running process found for this item (already stopped?).' 'WARN'
        return 0
    }
    $killed = 0
    foreach ($p in $targets) {
        $id = [int]$p.ProcessId
        $name = Get-ProcName $p
        if ($id -eq $PID) { Write-Log 'Skipped: that is this monitor itself.' 'WARN'; continue }
        if ($id -le 4) { Write-Log 'Skipped: protected system process.' 'WARN'; continue }
        if (Test-CriticalProcess $name ([string]$p.ExecutablePath)) {
            Write-Log ('Skipped critical Windows process {0} (PID {1}).' -f $name, $id) 'WARN'
            continue
        }
        try {
            Stop-Process -Id $id -Force -ErrorAction Stop
            Write-ActionLog ('Stopped {0} (PID {1}) {2}' -f $name, $id, $p.ExecutablePath)
            $killed++
        } catch {
            Write-Log ('Could not stop {0} (PID {1}): {2}' -f $name, $id, $_.Exception.Message) 'ERROR'
        }
    }
    return $killed
}

function Block-ThreatNetwork {
    param($Threat)
    $path = [string]$Threat.Path
    if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Write-Log 'No program file is known for this item, so a firewall rule cannot be created. Use Cut internet instead.' 'WARN'
        return $false
    }
    if (Test-WindowsPath $path) {
        Write-Log 'This is a Windows system program. Blocking it by path would break normal features.' 'WARN'
        return $false
    }
    $safeName = ($Threat.Name -replace '[^A-Za-z0-9_\-]', '_')
    $base = 'Mesh_{0}_{1}' -f $safeName, (Get-Date -Format 'HHmmss')
    try {
        New-NetFirewallRule -DisplayName ($base + '_OUT') -Direction Outbound -Action Block -Program $path -Profile Any -ErrorAction Stop | Out-Null
        New-NetFirewallRule -DisplayName ($base + '_IN') -Direction Inbound -Action Block -Program $path -Profile Any -ErrorAction Stop | Out-Null
        Write-ActionLog ('Blocked {0} from the network (firewall rules start with Mesh_).' -f $Threat.Name)
        return $true
    } catch {
        Write-Log ('Could not create the firewall rule: ' + $_.Exception.Message) 'ERROR'
        return $false
    }
}

function Move-ToQuarantine {
    param([string]$Path)
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $leaf  = Split-Path -Leaf $Path
    $dest  = Join-Path $script:QuarantineDir ('{0}_{1}.quarantine' -f $stamp, $leaf)
    $size  = (Get-Item -LiteralPath $Path).Length
    Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop
    $row = [PSCustomObject]@{ Time = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Original = $Path; Stored = $dest; Size = $size }
    $row | Export-Csv -LiteralPath $script:QuarantineIndex -NoTypeInformation -Append -Encoding UTF8
    return $dest
}

function Remove-ThreatFile {
    param($Threat, [string]$Mode, [switch]$NoConfirm)
    $path = [string]$Threat.Path
    if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Write-Log 'File path is not available or the file no longer exists.' 'WARN'
        return $false
    }
    if (Test-WindowsPath $path) {
        Write-Log 'Protected Windows file - refusing to touch it.' 'WARN'
        return $false
    }
    if ($Mode -eq 'Delete') {
        if (-not $NoConfirm) {
            if (-not (Confirm-Box ('Permanently delete this file?' + [Environment]::NewLine + $path))) { return $false }
        }
        try {
            Remove-Item -LiteralPath $path -Force -ErrorAction Stop
            Write-ActionLog ('Deleted ' + $path)
            return $true
        } catch {
            Write-Log ('Delete failed: {0} (if the file is in use, stop its process first)' -f $_.Exception.Message) 'ERROR'
            return $false
        }
    }
    try {
        $dest = Move-ToQuarantine $path
        Write-ActionLog ('Quarantined {0}' -f $path)
        return $true
    } catch {
        Write-Log ('Quarantine failed: {0} (if the file is in use, stop its process first)' -f $_.Exception.Message) 'ERROR'
        return $false
    }
}

function Invoke-PersistenceFix {
    param($Threat)
    $extra = $Threat.Extra
    switch ([string]$Threat.Category) {
        'STARTUP' {
            if ($extra -and $extra.Type -eq 'Reg') {
                if (Confirm-Box ('Remove the startup entry "' + $extra.ValueName + '"?' + [Environment]::NewLine + 'The old value is saved in the action log.')) {
                    try {
                        Write-ActionLog ('Removing startup entry {0} | {1} = {2}' -f $extra.Key, $extra.ValueName, $extra.Value)
                        Remove-ItemProperty -LiteralPath $extra.Key -Name $extra.ValueName -ErrorAction Stop
                    } catch {
                        Write-Log ('Could not remove it: ' + $_.Exception.Message) 'ERROR'
                    }
                }
            } elseif ($extra -and $extra.Type -eq 'File') {
                [void](Remove-ThreatFile $Threat 'Quarantine')
            } else {
                Write-Log 'No automatic fix is available for this item.' 'INFO'
            }
        }
        'TASK' {
            if ($extra -and $extra.Type -eq 'Task') {
                if (Confirm-Box ('Disable the scheduled task "' + $extra.TaskName + '"?')) {
                    try {
                        Disable-ScheduledTask -TaskName $extra.TaskName -TaskPath $extra.TaskPath -ErrorAction Stop | Out-Null
                        Write-ActionLog ('Disabled scheduled task ' + $extra.TaskPath + $extra.TaskName)
                    } catch {
                        Write-Log ('Could not disable it: ' + $_.Exception.Message) 'ERROR'
                    }
                }
            }
        }
        'DEFENDER' {
            if ($extra -and $extra.Type -eq 'DefExcl') {
                if (Confirm-Box ('Remove this Windows Defender exclusion?' + [Environment]::NewLine + $extra.Value)) {
                    try {
                        switch ([string]$extra.Kind) {
                            'Path'      { Remove-MpPreference -ExclusionPath ([string]$extra.Value) -ErrorAction Stop }
                            'Process'   { Remove-MpPreference -ExclusionProcess ([string]$extra.Value) -ErrorAction Stop }
                            'Extension' { Remove-MpPreference -ExclusionExtension ([string]$extra.Value) -ErrorAction Stop }
                        }
                        Write-ActionLog ('Removed Defender exclusion ({0}): {1}' -f $extra.Kind, $extra.Value)
                    } catch {
                        Write-Log ('Could not remove the exclusion: ' + $_.Exception.Message) 'ERROR'
                    }
                }
            } elseif ($extra -and $extra.Type -eq 'DefRt') {
                if (Confirm-Box 'Turn Windows Defender real-time protection back on?') {
                    try {
                        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                        Write-ActionLog 'Windows Defender real-time protection turned on'
                    } catch {
                        Write-Log ('Could not turn it on (Tamper Protection may block this): ' + $_.Exception.Message) 'ERROR'
                    }
                }
            } else {
                Write-Log 'No automatic fix is available for this item.' 'INFO'
            }
        }
        'ACCOUNT' {
            if ($extra -and $extra.Type -eq 'NewAdmin') {
                $acc = [string]$extra.Account
                $guard = Test-AccountActionSafe -Action 'RemoveAdmin' -Account $acc
                if (-not $guard.Ok) {
                    Write-Log $guard.Reason 'WARN'
                } elseif (Confirm-Box ('Remove "' + $acc + '" from the Administrators group?')) {
                    try {
                        Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $acc -ErrorAction Stop
                        Write-ActionLog ('Removed {0} from Administrators' -f $acc)
                    } catch {
                        try {
                            Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member (($acc -split '\\')[-1]) -ErrorAction Stop
                            Write-ActionLog ('Removed {0} from Administrators' -f $acc)
                        } catch {
                            Write-Log ('Could not remove it: ' + $_.Exception.Message) 'ERROR'
                        }
                    }
                }
            } elseif ($extra -and $extra.Type -eq 'NewUser') {
                $acc = [string]$extra.Account
                $guard = Test-AccountActionSafe -Action 'DisableUser' -Account $acc
                if (-not $guard.Ok) {
                    Write-Log $guard.Reason 'WARN'
                } elseif (Confirm-Box ('Disable the local account "' + $acc + '"?')) {
                    try {
                        Disable-LocalUser -Name $acc -ErrorAction Stop
                        Write-ActionLog ('Disabled local account {0}' -f $acc)
                    } catch {
                        Write-Log ('Could not disable it: ' + $_.Exception.Message) 'ERROR'
                    }
                }
            } else {
                Write-Log 'No automatic fix is available for this item.' 'INFO'
            }
        }
        'RDP' {
            if (Confirm-Box 'Turn Remote Desktop off again?') {
                try {
                    Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 1 -ErrorAction Stop
                    try { Disable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction Stop } catch {}
                    Write-ActionLog 'Remote Desktop turned off'
                } catch {
                    Write-Log ('Could not turn it off: ' + $_.Exception.Message) 'ERROR'
                }
            }
        }
        'SERVICE' {
            if ($extra -and $extra.Type -eq 'Service') {
                $sn = [string]$extra.ServiceName
                if (Confirm-Box ('Stop and disable the service "' + $sn + '"?' + [Environment]::NewLine + 'You can enable it again later in services.msc.')) {
                    try {
                        try { Stop-Service -Name $sn -Force -ErrorAction Stop } catch {}
                        Set-Service -Name $sn -StartupType Disabled -ErrorAction Stop
                        Write-ActionLog ('Disabled service ' + $sn)
                    } catch {
                        Write-Log ('Could not disable the service: ' + $_.Exception.Message) 'ERROR'
                    }
                }
            }
        }
        'HARDEN' {
            if ($extra -and $extra.Type -eq 'Firewall') {
                $fpn = [string]$extra.Profile
                if (Confirm-Box ('Turn Windows Firewall back on for the ' + $fpn + ' profile?')) {
                    try {
                        Set-NetFirewallProfile -Name $fpn -Enabled True -ErrorAction Stop
                        Write-ActionLog ('Windows Firewall turned on for ' + $fpn)
                    } catch {
                        Write-Log ('Could not turn the firewall on: ' + $_.Exception.Message) 'ERROR'
                    }
                }
            } elseif ($extra -and $extra.Type -eq 'Uac') {
                if (Confirm-Box ('Turn User Account Control back on?' + [Environment]::NewLine + 'A restart is needed for it to take effect.')) {
                    try {
                        Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -Value 1 -ErrorAction Stop
                        Write-ActionLog 'UAC turned on (restart required)'
                    } catch {
                        Write-Log ('Could not turn UAC on: ' + $_.Exception.Message) 'ERROR'
                    }
                }
            } else {
                Write-Log 'No automatic fix is available for this item.' 'INFO'
            }
        }
        'LOGON' {
            try {
                Start-Process -FilePath 'eventvwr.msc'
                Write-Log 'Opened Event Viewer. Look under Windows Logs > Security for event 4625.' 'INFO'
            } catch {
                Write-Log $_.Exception.Message 'ERROR'
            }
        }
        'HOSTS' {
            try {
                Start-Process -FilePath 'notepad.exe' -ArgumentList ('"{0}"' -f $Threat.Path)
                Write-Log 'Opened the hosts file in Notepad. Remove entries you do not recognise, then save.' 'INFO'
            } catch {
                Write-Log $_.Exception.Message 'ERROR'
            }
        }
        default { Write-Log 'No automatic fix is available for this item.' 'INFO' }
    }
}

function Open-FileLocation {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { Write-Log 'This item has no file path.' 'WARN'; return }
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $Path)
        } else {
            $dir = Split-Path -Parent $Path
            if ($dir -and (Test-Path -LiteralPath $dir)) {
                Start-Process -FilePath 'explorer.exe' -ArgumentList ('"{0}"' -f $dir)
            } else {
                Write-Log 'Location not found.' 'WARN'
            }
        }
    } catch {
        Write-Log $_.Exception.Message 'ERROR'
    }
}

function Copy-ThreatInfo {
    param($Threat)
    $text = @(
        'Mesh Security Monitor finding',
        ('Time    : {0}' -f $Threat.Time),
        ('Severity: {0}' -f $Threat.Severity),
        ('Finding : {0}' -f $Threat.Title),
        ('Program : {0}' -f $Threat.Name),
        ('PID     : {0}' -f $Threat.ProcId),
        ('Path    : {0}' -f $Threat.Path),
        ('Details : {0}' -f $Threat.Detail)
    ) -join [Environment]::NewLine
    try {
        Set-Clipboard -Value $text
        Write-Log 'Copied to the clipboard.' 'INFO'
    } catch {
        Write-Log 'Could not access the clipboard.' 'WARN'
    }
}

function Get-ThreatDetailsText {
    param($T)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine(('Finding   : [{0}] {1}' -f $T.Severity, $T.Title))
    [void]$sb.AppendLine(('Program   : {0}' -f $T.Name))
    [void]$sb.AppendLine(('Path      : {0}' -f $T.Path))
    [void]$sb.AppendLine(('Details   : {0}' -f $T.Detail))
    [void]$sb.AppendLine(('Detected  : {0}' -f $T.Time))
    [void]$sb.AppendLine('')
    if ($T.ProcId -gt 0) {
        $cim = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = {0}' -f [int]$T.ProcId) -ErrorAction SilentlyContinue
        if ($cim) {
            [void]$sb.AppendLine(('Command line : {0}' -f $cim.CommandLine))
            [void]$sb.AppendLine(('Started      : {0}' -f $cim.CreationDate))
            $par = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = {0}' -f [int]$cim.ParentProcessId) -ErrorAction SilentlyContinue
            if ($par) { [void]$sb.AppendLine(('Parent       : {0} (PID {1})' -f (Get-ProcName $par), $par.ProcessId)) }
        }
        $conns = @(Get-NetTCPConnection -OwningProcess ([int]$T.ProcId) -ErrorAction SilentlyContinue)
        if ($conns.Count -gt 0) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine('TCP connections:')
            foreach ($c in ($conns | Select-Object -First 20)) {
                [void]$sb.AppendLine(('  {0}:{1}  ->  {2}:{3}   {4}' -f $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.State))
            }
        }
    }
    if ($T.Path -and (Test-Path -LiteralPath $T.Path -PathType Leaf)) {
        [void]$sb.AppendLine('')
        $sig = Get-SigInfo $T.Path
        [void]$sb.AppendLine(('Signature : {0}  {1}' -f $sig.Status, $sig.Signer))
        try {
            $item = Get-Item -LiteralPath $T.Path
            [void]$sb.AppendLine(('Size      : {0}' -f (Format-Size $item.Length)))
            [void]$sb.AppendLine(('Created   : {0}' -f $item.CreationTime))
            $hash = Get-FileHash -LiteralPath $T.Path -Algorithm SHA256 -ErrorAction Stop
            [void]$sb.AppendLine(('SHA256    : {0}' -f $hash.Hash))
            [void]$sb.AppendLine('Look it up: https://www.virustotal.com/gui/file/' + $hash.Hash)
        } catch {}
    }
    if ($T.Path -and (Test-Path -LiteralPath $T.Path -PathType Leaf)) {
        try {
            $ext = [System.IO.Path]::GetExtension([string]$T.Path).ToLowerInvariant()
            if ($script:ScriptExts -contains $ext) {
                $cr = Test-ScriptContent ([string]$T.Path)
                [void]$sb.AppendLine('')
                if ($cr.Skipped) {
                    [void]$sb.AppendLine('Content scan: the file is empty or larger than 1 MB, so it was not scanned.')
                } elseif (@($cr.Labels).Count -gt 0) {
                    [void]$sb.AppendLine(('Content scan: score {0}. Found in the file text:' -f $cr.Score))
                    foreach ($lb in @($cr.Labels)) { [void]$sb.AppendLine('  - ' + $lb) }
                } else {
                    [void]$sb.AppendLine('Content scan: nothing suspicious found in the file text.')
                }
            }
        } catch {}
    }
    if ($T.Category -eq 'HOSTS' -and $T.Extra) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('Custom hosts entries:')
        foreach ($e in $T.Extra) { [void]$sb.AppendLine('  ' + $e) }
    }
    return $sb.ToString()
}

function Set-WaitCursor {
    param([bool]$On)
    try {
        if ($On) { $script:Window.Cursor = [System.Windows.Input.Cursors]::Wait } else { $script:Window.Cursor = $null }
    } catch {}
}

function Lock-Screen {
    try {
        Start-Process -FilePath 'rundll32.exe' -ArgumentList 'user32.dll,LockWorkStation' -ErrorAction Stop
    } catch {
        Write-Log ('Could not lock the screen: ' + $_.Exception.Message) 'ERROR'
    }
}

function Restore-Internet {
    Set-WaitCursor $true
    try {
        foreach ($n in @($script:NetCutNames)) {
            try { Enable-NetAdapter -Name $n -Confirm:$false -ErrorAction Stop } catch {}
        }
    } finally {
        Set-WaitCursor $false
    }
    $script:NetCutNames = @()
    $script:UI.btnCut.Content = 'Cut internet'
    Write-ActionLog 'Internet restored'
}

function Set-InternetCut {
    if (@($script:NetCutNames).Count -gt 0) { Restore-Internet; return }
    Set-WaitCursor $true
    try {
        $adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
        if ($adapters.Count -eq 0) {
            $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
        }
        if ($adapters.Count -eq 0) {
            Write-Log 'No active network adapters found - the internet may already be off.' 'WARN'
            return
        }
        $names = @($adapters | ForEach-Object { $_.Name })
        $done = New-Object 'System.Collections.Generic.List[string]'
        try {
            foreach ($n in $names) {
                Disable-NetAdapter -Name $n -Confirm:$false -ErrorAction Stop
                $done.Add($n)
            }
        } catch {
            Write-Log ('Could not disable the network: ' + $_.Exception.Message) 'ERROR'
        }
        if ($done.Count -gt 0) {
            $script:NetCutNames = @($done.ToArray())
            $script:UI.btnCut.Content = 'Restore internet'
            Write-ActionLog ('Internet cut (disabled: {0}). Press Restore internet to reconnect.' -f ($done -join ', '))
        }
    } finally {
        Set-WaitCursor $false
    }
}

function Start-DefenderQuick {
    if ($script:DefenderBusy) { Write-Log 'A Defender scan is already running.' 'WARN'; return }
    $script:DefenderBusy = $true
    $script:UI.btnDefScan.Content = 'Defender is scanning...'
    $script:UI.btnDefScan.IsEnabled = $false
    Write-ActionLog 'Windows Defender quick scan started'
    Start-AsyncCall -Runspace $script:MiscRS -Command 'Start-MpScan' -Params @{ ScanType = 'QuickScan' } -OnDone {
        param($res, $err, $errors)
        $script:DefenderBusy = $false
        $script:UI.btnDefScan.Content = 'Defender quick scan'
        $script:UI.btnDefScan.IsEnabled = $true
        if ($err -or @($errors).Count -gt 0) {
            Write-Log ('Defender scan problem: {0} {1}' -f $err, (@($errors) -join '; ')) 'ERROR'
        } else {
            Write-ActionLog 'Windows Defender quick scan finished (see Windows Security for results)'
        }
    }
}

# Defender cannot scan "a PID" directly, so this scans the program FILE behind the
# finding (the same file the running process was started from).
function Start-DefenderFileScan {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or (-not (Test-Path -LiteralPath $Path -PathType Leaf))) {
        Write-Log 'There is no file to scan for this item.' 'WARN'
        return
    }
    if ($script:DefenderBusy) { Write-Log 'A Defender scan is already running.' 'WARN'; return }
    $script:DefenderBusy = $true
    $script:DefFilePath  = $Path
    $script:UI.btnActDefFile.IsEnabled = $false
    $script:UI.btnDefScan.IsEnabled = $false
    Write-ActionLog ('Windows Defender scan of one file started: ' + $Path)
    Start-AsyncCall -Runspace $script:MiscRS -Command 'Start-MpScan' -Params @{ ScanType = 'CustomScan'; ScanPath = $Path } -OnDone {
        param($res, $err, $errors)
        $script:DefenderBusy = $false
        $script:UI.btnDefScan.IsEnabled = $true
        Update-FindingDetails
        if ($err -or @($errors).Count -gt 0) {
            Write-Log ('Defender file scan problem: {0} {1}' -f $err, (@($errors) -join '; ')) 'ERROR'
            return
        }
        $leaf = [System.IO.Path]::GetFileName([string]$script:DefFilePath)
        $hit = $false
        try {
            foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
                $resText = (@($d.Resources) -join ' ')
                if ($resText.IndexOf($leaf, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true }
            }
        } catch {}
        if ($hit) {
            Write-ActionLog ('Windows Defender has a detection on record for ' + $script:DefFilePath + ' (open Windows Security > Protection history)')
        } else {
            Write-ActionLog ('Windows Defender scan finished: no detection on record for ' + $script:DefFilePath)
        }
    }
}

# ----------------------------------------------------------------------
#  6. BACKGROUND WORK (runspaces) + SCAN FLOW
# ----------------------------------------------------------------------
function New-CoreRunspace {
    $rs = [runspacefactory]::CreateRunspace()
    $rs.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript($script:CoreScript.ToString())
    [void]$ps.Invoke()
    $ps.Dispose()
    return $rs
}

function New-PlainRunspace {
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    return $rs
}

function Start-AsyncCall {
    param($Runspace, [string]$Command, [hashtable]$Params, [scriptblock]$OnDone)
    $ps = [powershell]::Create()
    $ps.Runspace = $Runspace
    [void]$ps.AddCommand($Command)
    if ($Params) {
        foreach ($k in $Params.Keys) { [void]$ps.AddParameter($k, $Params[$k]) }
    }
    $handle = $ps.BeginInvoke()
    $script:Pending.Add([PSCustomObject]@{ PS = $ps; Handle = $handle; OnDone = $OnDone })
}

# ----------------------------------------------------------------------
#  v1.7 REAL-TIME PROTECTION (new downloads / USB, process starts, canary files,
#  optional hash list). Heavy work runs in background runspaces.
# ----------------------------------------------------------------------
function Write-WatchError {
    param([string]$Where, [string]$Msg)
    if (-not $script:WatchErrLogged.ContainsKey($Where)) {
        $script:WatchErrLogged[$Where] = $true
        Write-Log ('Real-time protection ({0}): {1}' -f $Where, $Msg) 'ERROR'
    }
}

function Get-TrustEntryList {
    return @($script:TrustMap.Keys | ForEach-Object { '{0}{1}{2}' -f $_, "`t", $script:TrustMap[$_] })
}

function Merge-WatchFindings {
    param($Base)
    $list = New-Object 'System.Collections.Generic.List[object]'
    $keys = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($t in @($Base)) {
        if ($null -ne $t) { $list.Add($t); [void]$keys.Add([string]$t.Key) }
    }
    foreach ($k in @($script:WatchFound.Keys)) {
        $t = $script:WatchFound[$k]
        $drop = $false
        $age = ((Get-Date) - [datetime]$t.Time).TotalHours
        if ($script:TrustMap.ContainsKey([string]$k)) { $drop = $true }
        elseif (([string]$t.Category -eq 'RANSOM') -and ($age -gt 168)) { $drop = $true }
        elseif (([string]$t.Category -eq 'NEWFILE') -or ([string]$t.Category -eq 'USB')) {
            if ($t.Path -and (-not (Test-Path -LiteralPath $t.Path))) { $drop = $true }
        }
        elseif (([string]$t.Category -ne 'RANSOM') -and ($age -gt 24)) { $drop = $true }
        if ($drop) { [void]$script:WatchFound.Remove($k); continue }
        if ($keys.Add([string]$k)) { $list.Add($t) }
    }
    return @($list.ToArray() | Sort-Object Rank, Category, Name)
}

function Show-FindingsNow {
    $script:UiFindings = @(Merge-WatchFindings $script:ScanFindings)
    $ui = $script:UI
    $high = @($script:UiFindings | Where-Object { $_.Severity -eq 'HIGH' }).Count
    $med  = @($script:UiFindings | Where-Object { $_.Severity -eq 'MEDIUM' }).Count
    $low  = @($script:UiFindings | Where-Object { $_.Severity -eq 'LOW' }).Count
    $ui.txtHigh.Text = [string]$high
    $ui.txtMed.Text  = [string]$med
    $ui.txtLow.Text  = [string]$low
    if (($high + $med) -gt 0) {
        $ui.txtBadge.Text = 'Attention needed'
        $ui.txtBadge.Foreground = (New-Brush '#FF5470')
        $ui.badge.Background = (New-Brush '#3A1420')
        $ui.badge.BorderBrush = (New-Brush '#FF5470')
    } else {
        $ui.txtBadge.Text = 'No active threats'
        $ui.txtBadge.Foreground = (New-Brush '#3DDC97')
        $ui.badge.Background = (New-Brush '#0F2E25')
        $ui.badge.BorderBrush = (New-Brush '#3DDC97')
    }
    Set-GridData $ui.gridFindings $script:UiFindings 'Key'
    Update-FindingDetails
}

function Add-WatchResults {
    param($Res, [string]$Source)
    $new = New-Object 'System.Collections.Generic.List[object]'
    foreach ($t in @($Res)) {
        if ($null -eq $t) { continue }
        if (-not $t.Key) { continue }
        if ($script:TrustMap.ContainsKey([string]$t.Key)) { continue }
        if (-not $script:WatchFound.ContainsKey([string]$t.Key)) {
            $script:WatchFound[[string]$t.Key] = $t
            $new.Add($t)
        }
    }
    if ($new.Count -gt 0) {
        Write-Log ('{0}: {1} new finding(s).' -f $Source, $new.Count) 'INFO'
        Send-NewAlerts @($new.ToArray())
        Show-FindingsNow
    }
}

# ---- process-start watch (WMI event, no polling) ----
function Initialize-ProcWatch {
    try {
        if ($script:ProcSubscribed) { return }
        Register-CimIndicationEvent -Namespace 'root/cimv2' -Query 'SELECT * FROM Win32_ProcessStartTrace' -SourceIdentifier 'MeshProcStart' -ErrorAction Stop | Out-Null
        $script:ProcSubscribed = $true
        Write-Log 'Process start watch is on.' 'INFO'
    } catch {
        Write-Log ('Process start watch could not start: ' + $_.Exception.Message) 'WARN'
    }
}

function Stop-ProcWatch {
    try { Unregister-Event -SourceIdentifier 'MeshProcStart' -ErrorAction SilentlyContinue } catch {}
    try { Get-Event -SourceIdentifier 'MeshProcStart' -ErrorAction SilentlyContinue | Remove-Event -ErrorAction SilentlyContinue } catch {}
    $script:ProcSubscribed = $false
    $script:ProcQueue.Clear()
}

function Receive-ProcStartEvents {
    if (-not $script:ProcSubscribed) { return }
    $evs = @(Get-Event -SourceIdentifier 'MeshProcStart' -ErrorAction SilentlyContinue)
    foreach ($e in $evs) {
        try {
            $n = $e.SourceEventArgs.NewEvent
            $name = [string]$n.ProcessName
            $id = [int]$n.ProcessID
            $pp = [int]$n.ParentProcessID
            if (($id -ne $PID) -and ($pp -ne $PID) -and ($script:ProcNoise -notcontains $name.ToLowerInvariant())) {
                $script:ProcQueue.Add([PSCustomObject]@{ ProcId = $id; ParentId = $pp; Name = $name })
            }
        } catch {}
        try { Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue } catch {}
    }
    if ($script:ProcQueue.Count -gt 300) { $script:ProcQueue.RemoveRange(0, $script:ProcQueue.Count - 300) }
}

function Start-ProcCheck {
    $take = [Math]::Min(40, $script:ProcQueue.Count)
    if ($take -le 0) { return }
    $items = @($script:ProcQueue.GetRange(0, $take).ToArray())
    $script:ProcQueue.RemoveRange(0, $take)
    $script:ProcBusy = $true
    $script:NextProc = (Get-Date).AddSeconds(2)
    Start-AsyncCall -Runspace $script:ProcRS -Command 'Invoke-ProcStartCheck' -Params @{ Options = (Get-ScanOptions); TrustEntries = (Get-TrustEntryList); Items = $items } -OnDone {
        param($res, $err, $errors)
        $script:ProcBusy = $false
        if ($err) { Write-WatchError 'process start' ([string]$err); return }
        Add-WatchResults $res 'Process start watch'
    }
}

# ---- new downloads / USB drives ----
function Start-FileWatch {
    $dirs = New-Object 'System.Collections.Generic.List[string]'
    $dl = Join-Path $env:USERPROFILE 'Downloads'
    if (Test-Path -LiteralPath $dl) { $dirs.Add($dl) }
    if ($script:Desktop -and (Test-Path -LiteralPath $script:Desktop)) { $dirs.Add($script:Desktop) }
    $current = New-Object 'System.Collections.Generic.HashSet[string]'
    $newDrives = New-Object 'System.Collections.Generic.List[string]'
    foreach ($d in @([System.IO.DriveInfo]::GetDrives())) {
        try {
            if (($d.DriveType -eq [System.IO.DriveType]::Removable) -and $d.IsReady) {
                $root = [string]$d.RootDirectory.FullName
                [void]$current.Add($root)
                if ($script:SeenDrives.Add($root)) { $newDrives.Add($root) }
            }
        } catch {}
    }
    $script:SeenDrives.IntersectWith($current)
    if ($newDrives.Count -gt 0) { Write-Log ('USB drive detected: {0}. Scanning its programs and scripts.' -f ($newDrives -join ', ')) 'INFO' }
    $script:WatchBusy = $true
    Start-AsyncCall -Runspace $script:WatchRS -Command 'Invoke-FileWatchScan' -Params @{
        Options = (Get-ScanOptions); TrustEntries = (Get-TrustEntryList)
        Dirs = @($dirs.ToArray()); Drives = @($newDrives.ToArray()); Since = $script:WatchSince
    } -OnDone {
        param($res, $err, $errors)
        $script:WatchBusy = $false
        if ($err) { Write-WatchError 'new files' ([string]$err); return }
        Add-WatchResults $res 'New file watch'
    }
}

# ---- ransomware canary files ----
function Get-CanaryPaths {
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($sf in @('MyDocuments', 'Desktop', 'MyPictures')) {
        try {
            $d = [Environment]::GetFolderPath($sf)
            if ($d -and (Test-Path -LiteralPath $d -PathType Container)) {
                $p = Join-Path $d '!!_Mesh_protection_file.docx'
                if (-not $out.Contains($p)) { $out.Add($p) }
            }
        } catch {}
    }
    return @($out.ToArray())
}

function Save-Canaries {
    try {
        $rows = @($script:Canaries.Values | ForEach-Object { [PSCustomObject]@{ Path = [string]$_.Path; Length = [long]$_.Length; Ticks = [long]$_.Ticks } })
        (ConvertTo-Json -InputObject @($rows)) | Set-Content -LiteralPath $script:CanaryFile -Encoding UTF8
    } catch {}
}

function New-CanaryFile {
    param([string]$Path)
    try {
        if (Test-Path -LiteralPath $Path) { try { [System.IO.File]::SetAttributes($Path, [System.IO.FileAttributes]::Normal) } catch {} }
        $bytes = New-Object byte[] 4096
        (New-Object System.Random).NextBytes($bytes)
        $text = 'Mesh Security Monitor protection file. Do not edit, move or delete. ' + [Convert]::ToBase64String($bytes)
        [System.IO.File]::WriteAllText($Path, $text, [System.Text.Encoding]::ASCII)
        [System.IO.File]::SetAttributes($Path, [System.IO.FileAttributes]::Hidden)
        $fi = New-Object System.IO.FileInfo -ArgumentList $Path
        $script:Canaries[$Path.ToLowerInvariant()] = @{ Path = $Path; Length = [long]$fi.Length; Ticks = [long]$fi.LastWriteTimeUtc.Ticks }
        return $true
    } catch {
        return $false
    }
}

function Invoke-CanaryTrip {
    param($Canary, [string]$What, [string]$Severity = 'HIGH')
    $path = [string]$Canary.Path
    $detail = ('The hidden decoy file {0} was {1}. Ransomware that encrypts or deletes your documents does exactly this. If you did not touch it yourself: press Cut internet now, shut the PC down, and do not open your files. Until then, check the Processes page (sort by CPU).' -f $path, $What)
    $t = [PSCustomObject]@{
        Severity = $Severity; Rank = [int]$script:SevRank[$Severity]; Category = 'RANSOM'
        Title = ('Possible ransomware: a protection file was ' + $What)
        Name = 'canary'; ProcId = 0; Path = ''; Detail = $detail
        Key = ('ransom|{0}|{1}' -f $path.ToLowerInvariant(), [DateTime]::UtcNow.Ticks)
        Extra = $null; Time = (Get-Date)
    }
    [void](New-CanaryFile $path)
    Save-Canaries
    Add-WatchResults @($t) 'Ransomware canary'
    if (Test-QuietNow) { Send-Notification -Title 'Mesh Security Monitor - RANSOMWARE WARNING' -Message (Limit-Text $t.Title 200) }
}

function Initialize-Canaries {
    $script:Canaries = @{}
    $saved = @()
    try {
        if (Test-Path -LiteralPath $script:CanaryFile) {
            $saved = @(Get-Content -LiteralPath $script:CanaryFile -Raw -Encoding UTF8 | ConvertFrom-Json)
        }
    } catch {}
    foreach ($p in @(Get-CanaryPaths)) {
        $ok = $false
        $had = $null
        foreach ($sv in $saved) {
            if ([string]$sv.Path -ieq $p) {
                $had = $sv
                try {
                    $fi = New-Object System.IO.FileInfo -ArgumentList $p
                    if ($fi.Exists -and ([long]$fi.Length -eq [long]$sv.Length) -and ([long]$fi.LastWriteTimeUtc.Ticks -eq [long]$sv.Ticks)) {
                        $script:Canaries[$p.ToLowerInvariant()] = @{ Path = $p; Length = [long]$sv.Length; Ticks = [long]$sv.Ticks }
                        $ok = $true
                    }
                } catch {}
            }
        }
        if (-not $ok) {
            if ($had) { Invoke-CanaryTrip @{ Path = $p } 'changed or removed while the monitor was not running' 'MEDIUM' } else { [void](New-CanaryFile $p) }
        }
    }
    Save-Canaries
}

function Remove-Canaries {
    foreach ($k in @($script:Canaries.Keys)) {
        try {
            $pth = [string]$script:Canaries[$k].Path
            [System.IO.File]::SetAttributes($pth, [System.IO.FileAttributes]::Normal)
            Remove-Item -LiteralPath $pth -Force -ErrorAction Stop
        } catch {}
    }
    $script:Canaries = @{}
    try { Remove-Item -LiteralPath $script:CanaryFile -Force -ErrorAction SilentlyContinue } catch {}
}

function Test-Canaries {
    foreach ($k in @($script:Canaries.Keys)) {
        $c = $script:Canaries[$k]
        $what = ''
        try {
            $fi = New-Object System.IO.FileInfo -ArgumentList ([string]$c.Path)
            if (-not $fi.Exists) { $what = 'deleted or renamed' }
            elseif (([long]$fi.Length -ne [long]$c.Length) -or ([long]$fi.LastWriteTimeUtc.Ticks -ne [long]$c.Ticks)) { $what = 'modified' }
        } catch {}
        if ($what) { Invoke-CanaryTrip $c $what 'HIGH' }
    }
}

# ---- optional hash list (abuse.ch) ----
function Start-FeedUpdate {
    param([switch]$Manual)
    if ($script:FeedBusy) { return }
    if ($script:RecentBusy) { $script:NextFeed = (Get-Date).AddMinutes(2); return }
    if (-not (Test-Path -LiteralPath $script:FeedKeyFile -PathType Leaf)) {
        if ($Manual) { Write-Log 'Save your free abuse.ch Auth-Key first (Settings > Real-time protection).' 'WARN' }
        $script:NextFeed = (Get-Date).AddHours(1)
        return
    }
    $script:FeedBusy = $true
    $script:NextFeed = (Get-Date).AddHours(12)
    Start-AsyncCall -Runspace $script:FileRS -Command 'Update-HashFeed' -Params @{ KeyFile = $script:FeedKeyFile; FeedFile = $script:FeedFile } -OnDone {
        param($res, $err, $errors)
        $script:FeedBusy = $false
        $r = $null
        if ($null -ne $res) { $r = @($res)[@($res).Count - 1] }
        if ($err -or ($null -eq $r)) { Write-Log ('Hash list update failed. ' + $err) 'WARN'; return }
        if ($r.Ok) {
            $script:FeedStamp = (Get-Date).ToString('yyyy-MM-dd HH:mm')
            Save-Settings
            Write-ActionLog ('Hash list updated: {0} new, {1} in total' -f $r.Added, $r.Total)
            Update-SettingsView
        } else {
            Write-Log ('Hash list not updated: ' + [string]$r.Message) 'WARN'
        }
    }
}

function Invoke-WatchTick {
    $now = Get-Date
    if ($script:WatchProcStart) {
        try {
            Receive-ProcStartEvents
            $gameBusy = ($script:PauseInGames -and $script:GameActive)
            if ((-not $script:ProcBusy) -and (-not $gameBusy) -and ($script:ProcQueue.Count -gt 0) -and ($now -ge $script:NextProc)) { Start-ProcCheck }
        } catch { Write-WatchError 'process start' $_.Exception.Message }
    }
    if ($script:WatchCanary -and ($now -ge $script:NextCanary)) {
        $script:NextCanary = $now.AddSeconds(2)
        try { Test-Canaries } catch { Write-WatchError 'canary' $_.Exception.Message }
    }
    if ($script:WatchFiles -and (-not $script:WatchBusy) -and ($now -ge $script:NextWatch)) {
        $script:NextWatch = $now.AddSeconds(8)
        try {
            if (-not ($script:PauseInGames -and $script:GameActive)) { Start-FileWatch }
        } catch { $script:WatchBusy = $false; Write-WatchError 'new files' $_.Exception.Message }
    }
    if ($script:HashFeed -and (-not $script:FeedBusy) -and ($now -ge $script:NextFeed)) {
        try { Start-FeedUpdate } catch { $script:FeedBusy = $false; Write-WatchError 'hash list' $_.Exception.Message }
    }
}

function Invoke-TrustAll {
    $items = @($script:UiFindings)
    if ($items.Count -eq 0) { Write-Log 'There are no findings to trust.' 'INFO'; return }
    # A trusted file that CHANGED is never trusted in bulk: look at each one yourself
    $todo = @($items | Where-Object { -not ([string]$_.Title).StartsWith('Trusted file CHANGED') })
    $skipped = $items.Count - $todo.Count
    if ($todo.Count -eq 0) {
        Write-Log 'Only changed trusted files are listed. They are not trusted in bulk; check each one.' 'WARN'
        return
    }
    $high = @($todo | Where-Object { $_.Severity -eq 'HIGH' }).Count
    $med  = @($todo | Where-Object { $_.Severity -eq 'MEDIUM' }).Count
    $low  = @($todo | Where-Object { $_.Severity -eq 'LOW' }).Count
    $nl = [Environment]::NewLine
    $msg = ('Trust ALL {0} findings in the list?' -f $todo.Count) + $nl + $nl +
           ('{0} high, {1} medium, {2} low.' -f $high, $med, $low) + $nl +
           'They will not be reported again (files are trusted by SHA-256 fingerprint, so a replaced file is reported). Only do this if you checked them.'
    if ($skipped -gt 0) { $msg += $nl + $nl + ('{0} changed trusted file(s) are skipped.' -f $skipped) }
    $msg += $nl + $nl + 'You can undo this with Clear trusted list on the Logs page.'
    if (-not (Confirm-Box $msg)) { return }
    Set-WaitCursor $true
    $done = 0
    $noHash = 0
    try {
        foreach ($t in $todo) {
            $hash = ''
            try {
                if ($t.Path -and (Test-Path -LiteralPath $t.Path -PathType Leaf)) {
                    # Very large files (over 150 MB) are trusted by path only, so the window does not freeze
                    $len = (Get-Item -LiteralPath $t.Path -ErrorAction Stop).Length
                    if ($len -le 157286400) { $hash = Get-FileSha256 $t.Path } else { $noHash++ }
                }
            } catch {}
            Add-IgnoreKey $t.Key $hash
            $done++
        }
    } finally {
        Set-WaitCursor $false
    }
    Write-ActionLog ('Trusted all: {0} finding(s) ({1} very large file(s) trusted by path only)' -f $done, $noHash)
    Start-Scan
}

function Start-Scan {
    if ($script:Scanning) { return }
    $script:Scanning = $true
    $script:UI.btnScan.IsEnabled = $false
    $script:UI.txtStatus.Text = 'Scanning...'
    $trustEntries = @($script:TrustMap.Keys | ForEach-Object { '{0}{1}{2}' -f $_, "`t", $script:TrustMap[$_] })
    Start-AsyncCall -Runspace $script:ScanRS -Command 'Invoke-CoreScan' -Params @{ Options = (Get-ScanOptions); TrustEntries = $trustEntries } -OnDone {
        param($res, $err, $errors)
        Complete-Scan $res $err $errors
    }
}

function Set-GridData {
    param($Grid, $Rows, [string]$KeyProp)
    $selKey = $null
    $sel = $Grid.SelectedItem
    if ($sel) { $selKey = [string]$sel.$KeyProp }
    $items = @($Rows)
    $Grid.ItemsSource = $null
    $Grid.ItemsSource = $items
    if ($null -ne $selKey) {
        foreach ($r in $items) {
            if ([string]$r.$KeyProp -eq $selKey) { $Grid.SelectedItem = $r; break }
        }
    }
}

function Update-ProcGrid {
    $rows = @($script:UiProcs)
    $f = ([string]$script:UI.txtProcFilter.Text).Trim()
    if ($f) {
        $rows = @($rows | Where-Object { ([string]$_.Name -like "*$f*") -or ([string]$_.ProcId -eq $f) -or ([string]$_.Path -like "*$f*") })
    }
    Set-GridData $script:UI.gridProc $rows 'ProcId'
}

function Update-NetGrid {
    $rows = @($script:UiNet)
    $f = ([string]$script:UI.txtNetFilter.Text).Trim()
    if ($f) {
        $rows = @($rows | Where-Object { ([string]$_.Name -like "*$f*") -or ([string]$_.Remote -like "*$f*") -or ([string]$_.Local -like "*$f*") -or ([string]$_.ProcId -eq $f) })
    }
    Set-GridData $script:UI.gridNet $rows 'Local'
}

function Send-NewAlerts {
    param($Threats)
    $titles = New-Object 'System.Collections.Generic.List[string]'
    foreach ($t in $Threats) {
        if ($t.Severity -eq 'LOW') { continue }
        if ($script:Alerted.Add($t.Key)) {
            $titles.Add($t.Title)
            Write-EventFile ('[{0}] {1} | {2} | PID {3} | {4}' -f $t.Severity, $t.Title, $t.Name, $t.ProcId, $t.Path)
            Write-Log ('New {0} finding: {1}' -f $t.Severity.ToLowerInvariant(), $t.Title) 'ALERT'
        }
    }
    if ($titles.Count -gt 0) {
        if (Test-QuietNow) {
            # Full-screen app running: no sound, no popup. Everything is still logged.
            foreach ($title in $titles) { $script:Suppressed.Add($title) }
            Write-Log ('Quiet mode: {0} alert(s) held until you leave full screen.' -f $titles.Count) 'INFO'
        } else {
            $msg = '{0} new finding(s). First: {1}' -f $titles.Count, $titles[0]
            Send-Notification -Title 'Mesh Security Monitor' -Message (Limit-Text $msg 200)
        }
    }
}

# Safe protection (optional): only REVERSIBLE actions. Never kills or deletes.
function Invoke-SafeProtection {
    param($Threats)
    if (-not $script:SafeMode) { return }
    foreach ($t in $Threats) {
        if ($t.Severity -ne 'HIGH') { continue }
        if ($t.Category -eq 'CONTENT') { continue }
        if (-not $t.Path) { continue }
        if (Test-WindowsPath $t.Path) { continue }
        if (-not (Test-Path -LiteralPath $t.Path -PathType Leaf)) { continue }
        if (-not $script:AutoBlocked.Add($t.Path.ToLowerInvariant())) { continue }
        if (Block-ThreatNetwork $t) {
            Write-Log ('Safe protection blocked {0} from the network. Undo it in the Logs page.' -f $t.Name) 'ALERT'
        }
    }
}

function Complete-Scan {
    param($Res, $Err, $Errors)
    $script:Scanning = $false
    $script:UI.btnScan.IsEnabled = $true
    $script:NextScan = (Get-Date).AddSeconds($script:Interval)
    if ($Err -or $null -eq $Res -or @($Res).Count -eq 0) {
        Write-Log ('Scan failed. {0} {1}' -f $Err, (@($Errors) -join '; ')) 'ERROR'
        return
    }
    $data = @($Res)[@($Res).Count - 1]
    $script:ScanFindings = @($data.Threats)
    $script:UiFindings = @(Merge-WatchFindings $script:ScanFindings)
    $script:UiProcs    = @($data.Processes)
    $script:UiNet      = @($data.Network)
    $script:UiStartup  = @($data.Startup)
    $high = @($script:UiFindings | Where-Object { $_.Severity -eq 'HIGH' }).Count
    $med  = @($script:UiFindings | Where-Object { $_.Severity -eq 'MEDIUM' }).Count
    $low  = @($script:UiFindings | Where-Object { $_.Severity -eq 'LOW' }).Count
    $ui = $script:UI
    $ui.txtHigh.Text = [string]$high
    $ui.txtMed.Text  = [string]$med
    $ui.txtLow.Text  = [string]$low
    $ui.txtTotal.Text = ('{0} in this scan. Scan {1} took {2} ms.' -f @($script:UiFindings).Count, $data.Count, $data.Ms)
    $ui.txtDefender.Text = [string]$data.Defender
    if (($high + $med) -gt 0) {
        $ui.txtBadge.Text = 'Attention needed'
        $ui.txtBadge.Foreground = (New-Brush '#FF5470')
        $ui.badge.Background = (New-Brush '#3A1420')
        $ui.badge.BorderBrush = (New-Brush '#FF5470')
    } else {
        $ui.txtBadge.Text = 'No active threats'
        $ui.txtBadge.Foreground = (New-Brush '#3DDC97')
        $ui.badge.Background = (New-Brush '#0F2E25')
        $ui.badge.BorderBrush = (New-Brush '#3DDC97')
    }
    Set-GridData $ui.gridFindings $script:UiFindings 'Key'
    Update-ProcGrid
    Update-NetGrid
    Set-GridData $ui.gridStartup $script:UiStartup 'Name'
    Add-TrendPoint $high $med
    Update-TrendChart
    Update-FindingDetails
    Send-NewAlerts $script:UiFindings
    Invoke-SafeProtection $script:UiFindings
}

function Invoke-PollTick {
    foreach ($item in $script:Pending.ToArray()) {
        if (-not $item.Handle.IsCompleted) { continue }
        [void]$script:Pending.Remove($item)
        $res = $null
        $err = $null
        try { $res = $item.PS.EndInvoke($item.Handle) } catch { $err = $_.Exception.Message }
        $errors = @()
        try { $errors = @($item.PS.Streams.Error | ForEach-Object { [string]$_ }) } catch {}
        try { $item.PS.Dispose() } catch {}
        try { & $item.OnDone $res $err $errors } catch { Write-Log ('Background task error: ' + $_.Exception.Message) 'ERROR' }
    }
    Invoke-Safe { Invoke-WatchTick }
    # Quiet mode: check every 2 s; when the full-screen app is gone, give ONE summary alert
    $now = Get-Date
    if ($now -ge $script:NextQuietCheck) {
        $script:NextQuietCheck = $now.AddSeconds(2)
        $script:QuietActive = Test-QuietNow
        $script:GameActive = Test-GameRunning
        if ((-not $script:QuietActive) -and ($script:Suppressed.Count -gt 0)) {
            $held  = $script:Suppressed.Count
            $first = [string]$script:Suppressed[0]
            $script:Suppressed.Clear()
            Send-Notification -Title 'Mesh Security Monitor' -Message (Limit-Text ('{0} alert(s) arrived while you were in full screen. First: {1}' -f $held, $first) 200)
        }
    }
    $quiet = ''
    if ($script:QuietActive) { $quiet = ' Quiet mode: full-screen app detected, alerts are held.' }
    if (-not $script:Scanning) {
        if ($script:AutoOn) {
            $left = [int][Math]::Ceiling(($script:NextScan - (Get-Date)).TotalSeconds)
            if ($left -le 0) {
                if ($script:PauseInGames -and $script:GameActive) {
                    # No scan while a game runs; it starts by itself as soon as you leave full screen
                    $script:UI.txtStatus.Text = 'Auto scan paused: a full-screen app is running. It continues when you leave it.'
                } else {
                    Start-Scan
                }
            } else {
                $script:UI.txtStatus.Text = ('Auto monitor is on. Next scan in {0} s.{1}' -f $left, $quiet)
            }
        } else {
            $script:UI.txtStatus.Text = ('Auto monitor is off. Press Scan now to check manually.' + $quiet)
        }
    }
}

# ----------------------------------------------------------------------
#  7. FINDINGS PAGE
# ----------------------------------------------------------------------
function Get-SelectedFinding {
    $sel = $script:UI.gridFindings.SelectedItem
    if (-not $sel) { Write-Log 'Select a finding first.' 'WARN' }
    return $sel
}

function Update-FindingDetails {
    $ui = $script:UI
    $t = $ui.gridFindings.SelectedItem
    $buttons = @('btnActStop', 'btnActBlock', 'btnActQuar', 'btnActDel', 'btnActStopQuar', 'btnActDetails', 'btnActDefFile', 'btnActOpen', 'btnActTrust', 'btnActFix', 'btnActCopy')
    if (-not $t) {
        $ui.txtDetTitle.Text = 'No finding selected'
        $ui.txtDetInfo.Text = 'Select a row above to see what was found and choose what to do about it. Nothing happens until you press a button.'
        foreach ($b in $buttons) { $ui[$b].IsEnabled = $false }
        return
    }
    $sevText = ([string]$t.Severity).Substring(0, 1) + ([string]$t.Severity).Substring(1).ToLowerInvariant()
    $ui.txtDetTitle.Text = ('{0}: {1}' -f $sevText, $t.Title)
    $path = ''
    if ($t.Path) { $path = [Environment]::NewLine + [string]$t.Path }
    $ui.txtDetInfo.Text = ([string]$t.Detail) + $path
    $hasPath = [bool]$t.Path
    $isWin = ($hasPath -and (Test-WindowsPath $t.Path))
    $ui.btnActStop.IsEnabled     = (($t.ProcId -gt 0) -or $hasPath)
    $ui.btnActBlock.IsEnabled    = ($hasPath -and (-not $isWin))
    $ui.btnActQuar.IsEnabled     = ($hasPath -and (-not $isWin))
    $ui.btnActDel.IsEnabled      = ($hasPath -and (-not $isWin))
    $ui.btnActStopQuar.IsEnabled = ($hasPath -and (-not $isWin))
    $ui.btnActOpen.IsEnabled     = $hasPath
    $ui.btnActDetails.IsEnabled  = $true
    $ui.btnActDefFile.IsEnabled  = ($hasPath -and (-not $script:DefenderBusy))
    $ui.btnActTrust.IsEnabled    = $true
    $ui.btnActCopy.IsEnabled     = $true
    $ui.btnActFix.IsEnabled      = (@('STARTUP', 'TASK', 'HOSTS', 'DEFENDER', 'ACCOUNT', 'RDP', 'LOGON', 'SERVICE', 'HARDEN') -contains [string]$t.Category)
}

# ----------------------------------------------------------------------
#  8. QUARANTINE + RECENT FILES + LOG VIEW + REPORT
# ----------------------------------------------------------------------
function Get-QuarantineRows {
    $rows = @()
    try {
        if (Test-Path -LiteralPath $script:QuarantineIndex) {
            $rows = @(Import-Csv -LiteralPath $script:QuarantineIndex -Encoding UTF8 | Where-Object { Test-Path -LiteralPath $_.Stored } | ForEach-Object {
                [PSCustomObject]@{
                    Time = $_.Time; Original = $_.Original; Stored = $_.Stored
                    SizeText = (Format-Size ([double]$_.Size))
                }
            })
        }
    } catch {}
    return $rows
}

function Update-QuarantineGrid {
    $script:UI.gridQuar.ItemsSource = $null
    $script:UI.gridQuar.ItemsSource = @(Get-QuarantineRows)
}

function Remove-QuarantineIndexRow {
    param([string]$Stored)
    try {
        $all = @(Import-Csv -LiteralPath $script:QuarantineIndex -Encoding UTF8 | Where-Object { $_.Stored -ne $Stored })
        if ($all.Count -gt 0) {
            $all | Export-Csv -LiteralPath $script:QuarantineIndex -NoTypeInformation -Encoding UTF8
        } else {
            Remove-Item -LiteralPath $script:QuarantineIndex -Force -ErrorAction SilentlyContinue
        }
    } catch {}
}

function Restore-Quarantined {
    $row = $script:UI.gridQuar.SelectedItem
    if (-not $row) { Write-Log 'Select a quarantined file first.' 'WARN'; return }
    if (-not (Confirm-Box ('Restore this file to its original location? It may be malware.' + [Environment]::NewLine + $row.Original))) { return }
    try {
        $dest = [string]$row.Original
        if (Test-Path -LiteralPath $dest) { $dest = $dest + '.restored' }
        $dir = Split-Path -Parent $dest
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        Move-Item -LiteralPath $row.Stored -Destination $dest -Force -ErrorAction Stop
        Remove-QuarantineIndexRow ([string]$row.Stored)
        Write-ActionLog ('Restored {0}' -f $dest)
    } catch {
        Write-Log ('Restore failed: ' + $_.Exception.Message) 'ERROR'
    }
    Update-QuarantineGrid
}

function Remove-Quarantined {
    $row = $script:UI.gridQuar.SelectedItem
    if (-not $row) { Write-Log 'Select a quarantined file first.' 'WARN'; return }
    if (-not (Confirm-Box ('Permanently delete the quarantined copy? This cannot be undone.' + [Environment]::NewLine + $row.Original))) { return }
    try {
        Remove-Item -LiteralPath $row.Stored -Force -ErrorAction Stop
        Remove-QuarantineIndexRow ([string]$row.Stored)
        Write-ActionLog ('Permanently deleted quarantined file {0}' -f $row.Original)
    } catch {
        Write-Log ('Delete failed: ' + $_.Exception.Message) 'ERROR'
    }
    Update-QuarantineGrid
}

function Start-RecentScan {
    if ($script:RecentBusy) { return }
    if ($script:FeedBusy) { $script:UI.txtRecentInfo.Text = 'The hash list is being updated. Try again in a moment.'; return }
    $script:RecentBusy = $true
    $script:UI.btnRecentScan.IsEnabled = $false
    $script:UI.txtRecentInfo.Text = 'Scanning folders. This can take a minute...'
    $mins = [int]$script:RecentMinutes[$script:RecentIdx]
    Start-AsyncCall -Runspace $script:FileRS -Command 'Find-RecentFiles' -Params @{ Minutes = $mins; OnlyPrograms = [bool]$script:RecentPrograms } -OnDone {
        param($res, $err, $errors)
        $script:RecentBusy = $false
        $script:UI.btnRecentScan.IsEnabled = $true
        $rows = @()
        if ($null -ne $res) { $rows = @($res) }
        $script:UiRecent = $rows
        $script:UI.gridRecent.ItemsSource = $null
        $script:UI.gridRecent.ItemsSource = $rows
        if ($err) {
            $script:UI.txtRecentInfo.Text = ('Scan failed: ' + $err)
        } else {
            $script:UI.txtRecentInfo.Text = ('{0} file(s) found. Select one or more, then quarantine or delete them.' -f $rows.Count)
        }
    }
}

function Invoke-RecentAction {
    param([string]$Mode)
    $sel = @($script:UI.gridRecent.SelectedItems)
    if ($sel.Count -eq 0) { Write-Log 'Select one or more files first.' 'WARN'; return }
    $verb = 'Quarantine'
    if ($Mode -eq 'Delete') { $verb = 'Permanently delete' }
    if (-not (Confirm-Box ('{0} {1} file(s)?' -f $verb, $sel.Count))) { return }
    $done = 0
    foreach ($r in $sel) {
        if (Remove-ThreatFile $r $Mode -NoConfirm) { $done++ }
    }
    Write-Log ('{0} of {1} file(s) processed.' -f $done, $sel.Count) 'DONE'
    Start-RecentScan
}

function Update-LogView {
    $file = $script:EventLog
    if ($script:LogMode -eq 'actions') { $file = $script:ActionLog }
    $text = '(empty)'
    try {
        if (Test-Path -LiteralPath $file) {
            $text = (@(Get-Content -LiteralPath $file -Tail 300 -Encoding UTF8) -join [Environment]::NewLine)
        }
    } catch {}
    $script:UI.txtLogView.Text = $text
    $script:UI.txtLogView.ScrollToEnd()
}

function Get-HtmlText {
    param($Text)
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

function Export-HtmlReport {
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $file  = Join-Path $script:Desktop ('MeshSecurityReport_{0}.html' -f $stamp)
    $threats = @($script:UiFindings)
    $sb = New-Object System.Text.StringBuilder
    foreach ($t in $threats) {
        $cls = ([string]$t.Severity).ToLowerInvariant()
        $row = '<tr class="{0}"><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td></tr>' -f $cls, (Get-HtmlText $t.Severity), (Get-HtmlText $t.Title), (Get-HtmlText $t.Name), (Get-HtmlText ($t.Detail + ' ' + $t.Path)), (Get-HtmlText $t.Time)
        [void]$sb.AppendLine($row)
    }
    $generated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $computer  = Get-HtmlText $env:COMPUTERNAME
    $count     = $threats.Count
    $defender  = Get-HtmlText $script:UI.txtDefender.Text
    if ($count -eq 0) {
        $body = '<p class="clean">No findings. The system looks clean.</p>'
    } else {
        $body = '<table><tr><th>Severity</th><th>Finding</th><th>Program</th><th>Details</th><th>Time</th></tr>' + $sb.ToString() + '</table>'
    }
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Mesh Security Monitor report - $computer</title>
<style>
body { font-family: "Segoe UI", sans-serif; background: #0A0E17; color: #E8EEF7; margin: 28px; }
h1 { color: #3DD6F5; font-weight: 600; }
p { color: #8A98AD; }
table { width: 100%; border-collapse: collapse; margin-top: 16px; }
th { background: #162033; color: #3DD6F5; text-align: left; padding: 9px; font-weight: 600; }
td { padding: 9px; border-bottom: 1px solid #1F2A3C; font-size: 13px; vertical-align: top; word-break: break-all; }
tr.high td { background: #2A1420; }
tr.medium td { background: #2A2416; }
tr.low td { background: #111826; }
.clean { color: #3DDC97; font-size: 18px; }
</style>
</head>
<body>
<h1>Mesh Security Monitor report</h1>
<p>Computer: $computer. Generated: $generated. Findings: $count.</p>
<p>$defender</p>
$body
</body>
</html>
"@
    try {
        $html | Out-File -LiteralPath $file -Encoding UTF8
        Write-ActionLog ('Report saved: ' + $file)
        Start-Process -FilePath $file
    } catch {
        Write-Log ('Could not save the report: ' + $_.Exception.Message) 'ERROR'
    }
}

# ----------------------------------------------------------------------
#  9. WINDOW (XAML)
# ----------------------------------------------------------------------
$script:XamlText = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Mesh Security Monitor v1.7" Width="1260" Height="820" MinWidth="1060" MinHeight="680"
        WindowStartupLocation="CenterScreen" Background="#0A0E17" Foreground="#E8EEF7"
        FontFamily="Segoe UI" FontSize="12" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
    <Style x:Key="BtnBase" TargetType="Button">
      <Setter Property="Background" Value="#162033"/>
      <Setter Property="Foreground" Value="#E8EEF7"/>
      <Setter Property="BorderBrush" Value="#26344A"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="14,8"/>
      <Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="bd" Property="BorderBrush" Value="#3DD6F5"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter TargetName="bd" Property="Opacity" Value="0.8"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter Property="Opacity" Value="0.38"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="BtnAccent" TargetType="Button" BasedOn="{StaticResource BtnBase}">
      <Setter Property="Background" Value="#3DD6F5"/>
      <Setter Property="Foreground" Value="#04222B"/>
      <Setter Property="BorderBrush" Value="#3DD6F5"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style x:Key="BtnDanger" TargetType="Button" BasedOn="{StaticResource BtnBase}">
      <Setter Property="Background" Value="#2A1420"/>
      <Setter Property="Foreground" Value="#FF8FA3"/>
      <Setter Property="BorderBrush" Value="#5A2233"/>
    </Style>
    <Style x:Key="BtnSm" TargetType="Button" BasedOn="{StaticResource BtnBase}">
      <Setter Property="Padding" Value="11,6"/>
      <Setter Property="Margin" Value="0,0,8,8"/>
    </Style>
    <Style x:Key="BtnSmDanger" TargetType="Button" BasedOn="{StaticResource BtnDanger}">
      <Setter Property="Padding" Value="11,6"/>
      <Setter Property="Margin" Value="0,0,8,8"/>
    </Style>
    <Style x:Key="NavBtn" TargetType="RadioButton">
      <Setter Property="Foreground" Value="#8A98AD"/>
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="Margin" Value="0,0,0,4"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="bd" Background="Transparent" CornerRadius="6" Padding="14,10" BorderThickness="3,0,0,0" BorderBrush="Transparent">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="bd" Property="Background" Value="#131C2B"/>
              </Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="bd" Property="Background" Value="#16243A"/>
                <Setter TargetName="bd" Property="BorderBrush" Value="#3DD6F5"/>
                <Setter Property="Foreground" Value="#E8EEF7"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Background" Value="#0D1320"/>
      <Setter Property="Foreground" Value="#E8EEF7"/>
      <Setter Property="BorderBrush" Value="#26344A"/>
      <Setter Property="CaretBrush" Value="#3DD6F5"/>
      <Setter Property="Padding" Value="8,6"/>
    </Style>
    <Style TargetType="ListBox">
      <Setter Property="Background" Value="#0D1320"/>
      <Setter Property="Foreground" Value="#E8EEF7"/>
      <Setter Property="BorderBrush" Value="#26344A"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="#0D1320"/>
      <Setter Property="Foreground" Value="#E8EEF7"/>
      <Setter Property="BorderBrush" Value="#1F2A3C"/>
      <Setter Property="RowBackground" Value="#0D1320"/>
      <Setter Property="AlternatingRowBackground" Value="#101827"/>
      <Setter Property="GridLinesVisibility" Value="None"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="CanUserResizeRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
      <Setter Property="SelectionUnit" Value="FullRow"/>
      <Setter Property="RowHeaderWidth" Value="0"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#162033"/>
      <Setter Property="Foreground" Value="#8A98AD"/>
      <Setter Property="Padding" Value="10,8"/>
      <Setter Property="BorderBrush" Value="#1F2A3C"/>
      <Setter Property="BorderThickness" Value="0,0,1,1"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style TargetType="DataGridRow">
      <Setter Property="Foreground" Value="#E8EEF7"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True">
          <Setter Property="Background" Value="#152238"/>
        </Trigger>
        <Trigger Property="IsSelected" Value="True">
          <Setter Property="Background" Value="#17384A"/>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="Foreground" Value="#E8EEF7"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="8,6"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="Transparent" Padding="{TemplateBinding Padding}">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PanelBox" TargetType="Border">
      <Setter Property="Background" Value="#111826"/>
      <Setter Property="BorderBrush" Value="#1F2A3C"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="8"/>
      <Setter Property="Padding" Value="16,14"/>
    </Style>
    <Style x:Key="PathText" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Cascadia Mono, Consolas"/>
      <Setter Property="FontSize" Value="11"/>
    </Style>
  </Window.Resources>

  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="130"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- Header: wordmark + protection state -->
    <Border Grid.Row="0" Background="#0D1320" BorderBrush="#1F2A3C" BorderThickness="0,0,0,1" Padding="22,14">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel Orientation="Horizontal">
          <Grid Width="42" Height="42" Margin="0,0,14,0">
            <Polygon Points="21,2 38,11.5 38,30.5 21,40 4,30.5 4,11.5" Stroke="#3DD6F5" StrokeThickness="2" Fill="#0F2A36"/>
            <Polygon Points="21,12 29,16.5 29,25.5 21,30 13,25.5 13,16.5" Stroke="#3DD6F5" StrokeThickness="1" Fill="Transparent" Opacity="0.55"/>
            <Ellipse Width="7" Height="7" Fill="#3DD6F5"/>
          </Grid>
          <StackPanel VerticalAlignment="Center">
            <StackPanel Orientation="Horizontal">
              <TextBlock Text="Mesh Security Monitor" FontSize="20" FontWeight="SemiBold" Foreground="#E8EEF7"/>
              <Border Background="#162033" BorderBrush="#26344A" BorderThickness="1" CornerRadius="9" Padding="8,1" Margin="12,4,0,0">
                <TextBlock Text="v1.7" FontSize="11" Foreground="#8A98AD"/>
              </Border>
            </StackPanel>
            <TextBlock x:Name="txtDefender" Text="Starting up..." Foreground="#8A98AD" FontSize="11.5" Margin="0,3,0,0"/>
          </StackPanel>
        </StackPanel>
        <Border x:Name="badge" Grid.Column="1" CornerRadius="18" Padding="20,9" Background="#162033" BorderBrush="#26344A" BorderThickness="1" VerticalAlignment="Center">
          <TextBlock x:Name="txtBadge" Text="Starting" FontSize="14" FontWeight="SemiBold" Foreground="#8A98AD"/>
        </Border>
      </Grid>
    </Border>

    <!-- Control bar -->
    <Border Grid.Row="1" Background="#0A0E17" BorderBrush="#1F2A3C" BorderThickness="0,0,0,1" Padding="22,12">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="*"/>
          <ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel Orientation="Horizontal">
          <Button x:Name="btnScan" Style="{StaticResource BtnAccent}" Content="Scan now"/>
          <Button x:Name="btnAuto" Style="{StaticResource BtnBase}" Content="Auto monitor: on"/>
          <Button x:Name="btnInterval" Style="{StaticResource BtnBase}" Content="Every 20 s"/>
          <Button x:Name="btnSafe" Style="{StaticResource BtnBase}" Content="Safe protection: off"/>
        </StackPanel>
        <StackPanel Grid.Column="1" Orientation="Horizontal">
          <Button x:Name="btnDefScan" Style="{StaticResource BtnBase}" Content="Defender quick scan"/>
          <Button x:Name="btnCut" Style="{StaticResource BtnDanger}" Content="Cut internet"/>
          <Button x:Name="btnLock" Style="{StaticResource BtnBase}" Content="Lock screen"/>
          <Button x:Name="btnLockdown" Style="{StaticResource BtnDanger}" Content="Full lockdown" Margin="0"/>
        </StackPanel>
      </Grid>
    </Border>

    <!-- Main: navigation + pages -->
    <Grid Grid.Row="2">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="200"/>
        <ColumnDefinition Width="*"/>
      </Grid.ColumnDefinitions>

      <Border Grid.Column="0" Background="#0D1320" BorderBrush="#1F2A3C" BorderThickness="0,0,1,0" Padding="12,16">
        <StackPanel>
          <RadioButton x:Name="navFindings" Style="{StaticResource NavBtn}" GroupName="nav" IsChecked="True" Content="Findings"/>
          <RadioButton x:Name="navProcesses" Style="{StaticResource NavBtn}" GroupName="nav" Content="Processes"/>
          <RadioButton x:Name="navNetwork" Style="{StaticResource NavBtn}" GroupName="nav" Content="Network"/>
          <RadioButton x:Name="navStartup" Style="{StaticResource NavBtn}" GroupName="nav" Content="Startup"/>
          <RadioButton x:Name="navRecent" Style="{StaticResource NavBtn}" GroupName="nav" Content="Recent files"/>
          <RadioButton x:Name="navQuarantine" Style="{StaticResource NavBtn}" GroupName="nav" Content="Quarantine"/>
          <RadioButton x:Name="navLogs" Style="{StaticResource NavBtn}" GroupName="nav" Content="Logs and reports"/>
          <RadioButton x:Name="navSettings" Style="{StaticResource NavBtn}" GroupName="nav" Content="Settings"/>
        </StackPanel>
      </Border>

      <Grid Grid.Column="1">

        <!-- Findings -->
        <Grid x:Name="pageFindings" Margin="18" Visibility="Visible">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <Grid Grid.Row="0" Margin="0,0,0,12">
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="Auto"/>
              <ColumnDefinition Width="*"/>
              <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <StackPanel Orientation="Horizontal">
              <Ellipse Width="10" Height="10" Fill="#FF5470" VerticalAlignment="Center" Margin="0,0,8,0"/>
              <TextBlock x:Name="txtHigh" Text="0" FontSize="22" FontWeight="SemiBold" VerticalAlignment="Center"/>
              <TextBlock Text="high" Foreground="#8A98AD" VerticalAlignment="Center" Margin="6,2,26,0"/>
              <Ellipse Width="10" Height="10" Fill="#F5B942" VerticalAlignment="Center" Margin="0,0,8,0"/>
              <TextBlock x:Name="txtMed" Text="0" FontSize="22" FontWeight="SemiBold" VerticalAlignment="Center"/>
              <TextBlock Text="medium" Foreground="#8A98AD" VerticalAlignment="Center" Margin="6,2,26,0"/>
              <Ellipse Width="10" Height="10" Fill="#8A98AD" VerticalAlignment="Center" Margin="0,0,8,0"/>
              <TextBlock x:Name="txtLow" Text="0" FontSize="22" FontWeight="SemiBold" VerticalAlignment="Center"/>
              <TextBlock Text="low" Foreground="#8A98AD" VerticalAlignment="Center" Margin="6,2,0,0"/>
            </StackPanel>
            <TextBlock x:Name="txtTotal" Grid.Column="1" Text="" Foreground="#8A98AD" HorizontalAlignment="Right" VerticalAlignment="Center"/>
            <StackPanel Grid.Column="2" Orientation="Horizontal" Margin="18,0,0,0" VerticalAlignment="Center">
              <TextBlock x:Name="txtTrend" Text="Alerts per scan" Foreground="#8A98AD" FontSize="11" VerticalAlignment="Center" Margin="0,0,10,0"/>
              <Canvas x:Name="canTrend" Width="240" Height="30" ClipToBounds="True"/>
            </StackPanel>
          </Grid>

          <DataGrid x:Name="gridFindings" Grid.Row="1">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" Width="90">
                <DataGridTextColumn.ElementStyle>
                  <Style TargetType="TextBlock">
                    <Setter Property="FontWeight" Value="SemiBold"/>
                    <Style.Triggers>
                      <DataTrigger Binding="{Binding Severity}" Value="HIGH">
                        <Setter Property="Foreground" Value="#FF5470"/>
                      </DataTrigger>
                      <DataTrigger Binding="{Binding Severity}" Value="MEDIUM">
                        <Setter Property="Foreground" Value="#F5B942"/>
                      </DataTrigger>
                      <DataTrigger Binding="{Binding Severity}" Value="LOW">
                        <Setter Property="Foreground" Value="#8A98AD"/>
                      </DataTrigger>
                    </Style.Triggers>
                  </Style>
                </DataGridTextColumn.ElementStyle>
              </DataGridTextColumn>
              <DataGridTextColumn Header="Finding" Binding="{Binding Title}" Width="*"/>
              <DataGridTextColumn Header="Program" Binding="{Binding Name}" Width="170"/>
              <DataGridTextColumn Header="PID" Binding="{Binding ProcId}" Width="70"/>
              <DataGridTextColumn Header="Detected" Binding="{Binding Time, StringFormat=HH:mm:ss}" Width="90"/>
            </DataGrid.Columns>
          </DataGrid>

          <Border Grid.Row="2" Style="{StaticResource PanelBox}" Margin="0,12,0,0">
            <StackPanel>
              <TextBlock x:Name="txtDetTitle" Text="No finding selected" FontSize="14" FontWeight="SemiBold"/>
              <TextBlock x:Name="txtDetInfo" Text="" Foreground="#8A98AD" TextWrapping="Wrap" Margin="0,4,0,12" Style="{StaticResource PathText}"/>
              <WrapPanel>
                <Button x:Name="btnActStop" Style="{StaticResource BtnSm}" Content="Stop process"/>
                <Button x:Name="btnActBlock" Style="{StaticResource BtnSm}" Content="Block network"/>
                <Button x:Name="btnActQuar" Style="{StaticResource BtnSm}" Content="Quarantine file"/>
                <Button x:Name="btnActStopQuar" Style="{StaticResource BtnSm}" Content="Stop and quarantine"/>
                <Button x:Name="btnActDel" Style="{StaticResource BtnSmDanger}" Content="Delete file"/>
                <Button x:Name="btnActDetails" Style="{StaticResource BtnSm}" Content="Details"/>
                <Button x:Name="btnActDefFile" Style="{StaticResource BtnSm}" Content="Scan with Defender"/>
                <Button x:Name="btnActOpen" Style="{StaticResource BtnSm}" Content="Open location"/>
                <Button x:Name="btnActFix" Style="{StaticResource BtnSm}" Content="Fix persistence"/>
                <Button x:Name="btnActTrust" Style="{StaticResource BtnSm}" Content="Trust this"/>
                <Button x:Name="btnTrustAll" Style="{StaticResource BtnSm}" Content="Trust all"/>
                <Button x:Name="btnActCopy" Style="{StaticResource BtnSm}" Content="Copy info"/>
              </WrapPanel>
            </StackPanel>
          </Border>
        </Grid>

        <!-- Processes -->
        <Grid x:Name="pageProcesses" Margin="18" Visibility="Collapsed">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,12">
            <TextBlock Text="Filter" Foreground="#8A98AD" VerticalAlignment="Center" Margin="0,0,10,0"/>
            <TextBox x:Name="txtProcFilter" Width="300"/>
            <TextBlock Text="CPU is the share of total processor time since the last scan." Foreground="#8A98AD" VerticalAlignment="Center" Margin="16,0,0,0"/>
          </StackPanel>
          <DataGrid x:Name="gridProc" Grid.Row="1">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Process" Binding="{Binding Name}" Width="180"/>
              <DataGridTextColumn Header="PID" Binding="{Binding ProcId}" Width="70"/>
              <DataGridTextColumn Header="CPU %" Binding="{Binding Cpu, StringFormat=N1}" Width="70"/>
              <DataGridTextColumn Header="Memory (MB)" Binding="{Binding RamMb, StringFormat=N1}" Width="100"/>
              <DataGridTextColumn Header="Signature" Binding="{Binding Signature}" Width="100"/>
              <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
          <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,12,0,0">
            <Button x:Name="btnProcStop" Style="{StaticResource BtnDanger}" Content="Stop selected process"/>
            <Button x:Name="btnProcOpen" Style="{StaticResource BtnBase}" Content="Open location"/>
          </StackPanel>
        </Grid>

        <!-- Network -->
        <Grid x:Name="pageNetwork" Margin="18" Visibility="Collapsed">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,12">
            <TextBlock Text="Filter" Foreground="#8A98AD" VerticalAlignment="Center" Margin="0,0,10,0"/>
            <TextBox x:Name="txtNetFilter" Width="300"/>
            <TextBlock Text="TCP connections and listeners, plus UDP endpoints. Internet = the remote address is public." Foreground="#8A98AD" VerticalAlignment="Center" Margin="16,0,0,0"/>
          </StackPanel>
          <DataGrid x:Name="gridNet" Grid.Row="1">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Proto" Binding="{Binding Proto}" Width="60"/>
              <DataGridTextColumn Header="Program" Binding="{Binding Name}" Width="160"/>
              <DataGridTextColumn Header="PID" Binding="{Binding ProcId}" Width="70"/>
              <DataGridTextColumn Header="Local" Binding="{Binding Local}" Width="190"/>
              <DataGridTextColumn Header="Remote" Binding="{Binding Remote}" Width="*"/>
              <DataGridTextColumn Header="State" Binding="{Binding State}" Width="110"/>
              <DataGridTextColumn Header="Internet" Binding="{Binding External}" Width="80"/>
            </DataGrid.Columns>
          </DataGrid>
          <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,12,0,0">
            <Button x:Name="btnNetBlock" Style="{StaticResource BtnDanger}" Content="Block selected program"/>
            <Button x:Name="btnNetOpen" Style="{StaticResource BtnBase}" Content="Open location"/>
          </StackPanel>
        </Grid>

        <!-- Startup -->
        <Grid x:Name="pageStartup" Margin="18" Visibility="Collapsed">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <TextBlock Grid.Row="0" Text="Programs that start with Windows: Run keys, Startup folders and non-Microsoft scheduled tasks." Foreground="#8A98AD" Margin="0,0,0,12"/>
          <DataGrid x:Name="gridStartup" Grid.Row="1">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="90">
                <DataGridTextColumn.ElementStyle>
                  <Style TargetType="TextBlock">
                    <Setter Property="FontWeight" Value="SemiBold"/>
                    <Style.Triggers>
                      <DataTrigger Binding="{Binding Status}" Value="Suspicious">
                        <Setter Property="Foreground" Value="#F5B942"/>
                      </DataTrigger>
                      <DataTrigger Binding="{Binding Status}" Value="OK">
                        <Setter Property="Foreground" Value="#3DDC97"/>
                      </DataTrigger>
                    </Style.Triggers>
                  </Style>
                </DataGridTextColumn.ElementStyle>
              </DataGridTextColumn>
              <DataGridTextColumn Header="Type" Binding="{Binding Kind}" Width="110"/>
              <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="200"/>
              <DataGridTextColumn Header="Command" Binding="{Binding Command}" Width="*"/>
              <DataGridTextColumn Header="Location" Binding="{Binding Location}" Width="240"/>
            </DataGrid.Columns>
          </DataGrid>
          <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,12,0,0">
            <Button x:Name="btnStartupFix" Style="{StaticResource BtnDanger}" Content="Remove or disable selected"/>
            <Button x:Name="btnStartupOpen" Style="{StaticResource BtnBase}" Content="Open location"/>
          </StackPanel>
        </Grid>

        <!-- Recent files -->
        <Grid x:Name="pageRecent" Margin="18" Visibility="Collapsed">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <StackPanel Grid.Row="0" Margin="0,0,0,12">
            <StackPanel Orientation="Horizontal">
              <Button x:Name="btnRecentWindow" Style="{StaticResource BtnBase}" Content="Created in the last: 1 hour"/>
              <Button x:Name="btnRecentType" Style="{StaticResource BtnBase}" Content="Programs and scripts"/>
              <Button x:Name="btnRecentScan" Style="{StaticResource BtnAccent}" Content="Find files"/>
            </StackPanel>
            <TextBlock x:Name="txtRecentInfo" Text="Look for files a threat may have just dropped. You choose what to quarantine or delete." Foreground="#8A98AD" Margin="0,10,0,0"/>
          </StackPanel>
          <DataGrid x:Name="gridRecent" Grid.Row="1" SelectionMode="Extended">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Created" Binding="{Binding Created, StringFormat='MM-dd HH:mm'}" Width="110"/>
              <DataGridTextColumn Header="Size" Binding="{Binding SizeText}" Width="90"/>
              <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="220"/>
              <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
          <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,12,0,0">
            <Button x:Name="btnRecentQuar" Style="{StaticResource BtnBase}" Content="Quarantine selected"/>
            <Button x:Name="btnRecentDel" Style="{StaticResource BtnDanger}" Content="Delete selected"/>
            <Button x:Name="btnRecentOpen" Style="{StaticResource BtnBase}" Content="Open location"/>
          </StackPanel>
        </Grid>

        <!-- Quarantine -->
        <Grid x:Name="pageQuarantine" Margin="18" Visibility="Collapsed">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <TextBlock Grid.Row="0" Text="Files moved here cannot run. Restore puts a file back where it came from." Foreground="#8A98AD" Margin="0,0,0,12"/>
          <DataGrid x:Name="gridQuar" Grid.Row="1">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Quarantined" Binding="{Binding Time}" Width="150"/>
              <DataGridTextColumn Header="Original location" Binding="{Binding Original}" Width="*"/>
              <DataGridTextColumn Header="Size" Binding="{Binding SizeText}" Width="90"/>
            </DataGrid.Columns>
          </DataGrid>
          <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,12,0,0">
            <Button x:Name="btnQuarRestore" Style="{StaticResource BtnBase}" Content="Restore selected"/>
            <Button x:Name="btnQuarPurge" Style="{StaticResource BtnDanger}" Content="Delete permanently"/>
            <Button x:Name="btnQuarRefresh" Style="{StaticResource BtnBase}" Content="Refresh"/>
            <Button x:Name="btnQuarFolder" Style="{StaticResource BtnBase}" Content="Open folder"/>
          </StackPanel>
        </Grid>

        <!-- Logs and reports -->
        <Grid x:Name="pageLogs" Margin="18" Visibility="Collapsed">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <WrapPanel Grid.Row="0" Margin="0,0,0,4">
            <Button x:Name="btnLogEvents" Style="{StaticResource BtnSm}" Content="Detected events"/>
            <Button x:Name="btnLogActions" Style="{StaticResource BtnSm}" Content="Actions you took"/>
            <Button x:Name="btnLogRefresh" Style="{StaticResource BtnSm}" Content="Refresh"/>
            <Button x:Name="btnReport" Style="{StaticResource BtnSm}" Content="Export HTML report"/>
            <Button x:Name="btnFirewall" Style="{StaticResource BtnSm}" Content="Remove my firewall blocks"/>
            <Button x:Name="btnClearTrust" Style="{StaticResource BtnSm}" Content="Clear trusted list"/>
            <Button x:Name="btnOpenData" Style="{StaticResource BtnSm}" Content="Open data folder"/>
          </WrapPanel>
          <TextBox x:Name="txtLogView" Grid.Row="1" IsReadOnly="True" FontFamily="Cascadia Mono, Consolas" FontSize="11.5" TextWrapping="NoWrap" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto"/>
        </Grid>

        <!-- Settings -->
        <ScrollViewer x:Name="pageSettings" Margin="18" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
          <StackPanel>
            <Border Style="{StaticResource PanelBox}" Margin="0,0,0,12">
              <StackPanel>
                <TextBlock Text="What to watch" FontSize="14" FontWeight="SemiBold"/>
                <TextBlock Text="The first scan saves a baseline: your Defender exclusions, user accounts, administrators and the Remote Desktop state. Later changes raise a finding." Foreground="#8A98AD" TextWrapping="Wrap" Margin="0,4,0,12"/>
                <WrapPanel>
                  <Button x:Name="btnSetDefender" Style="{StaticResource BtnSm}" Content="Defender exclusions watch: on"/>
                  <Button x:Name="btnSetAccounts" Style="{StaticResource BtnSm}" Content="Accounts and admins watch: on"/>
                  <Button x:Name="btnSetRdp" Style="{StaticResource BtnSm}" Content="Remote Desktop watch: on"/>
                  <Button x:Name="btnSetLogons" Style="{StaticResource BtnSm}" Content="Failed sign-in watch: on"/>
                  <Button x:Name="btnSetLogonLimit" Style="{StaticResource BtnSm}" Content="Alert after 5 failed sign-ins"/>
                </WrapPanel>
              </StackPanel>
            </Border>

            <Border Style="{StaticResource PanelBox}" Margin="0,0,0,12">
              <StackPanel>
                <TextBlock Text="Alerts and window" FontSize="14" FontWeight="SemiBold"/>
                <TextBlock Text="Quiet mode holds sounds and popups while a game, video or presentation runs in full screen (or Focus assist is on). You get one summary afterwards. Everything is still logged." Foreground="#8A98AD" TextWrapping="Wrap" Margin="0,4,0,12"/>
                <WrapPanel>
                  <Button x:Name="btnSetQuiet" Style="{StaticResource BtnSm}" Content="Quiet mode in full screen: on"/>
                  <Button x:Name="btnSetPause" Style="{StaticResource BtnSm}" Content="Pause scans in full screen: on"/>
                  <Button x:Name="btnSetTray" Style="{StaticResource BtnSm}" Content="Close button hides to tray: on"/>
                  <Button x:Name="btnSetAutostart" Style="{StaticResource BtnSm}" Content="Start with Windows: off"/>
                  <Button x:Name="btnSetCpu" Style="{StaticResource BtnSm}" Content="High CPU alert at 70%"/>
                </WrapPanel>
              </StackPanel>
            </Border>

            <Border Style="{StaticResource PanelBox}" Margin="0,0,0,12">
              <StackPanel>
                <TextBlock Text="Trusted program names" FontSize="14" FontWeight="SemiBold"/>
                <TextBlock Text="Programs with these names are never flagged. To trust one specific file, use Trust this on a finding: it saves the file's SHA-256 fingerprint, so a replaced file is reported again." Foreground="#8A98AD" TextWrapping="Wrap" Margin="0,4,0,12"/>
                <ListBox x:Name="lstTrusted" Height="120" Margin="0,0,0,10"/>
                <StackPanel Orientation="Horizontal">
                  <TextBox x:Name="txtTrustAdd" Width="240" Margin="0,0,8,0"/>
                  <Button x:Name="btnTrustAdd" Style="{StaticResource BtnBase}" Content="Add name"/>
                  <Button x:Name="btnTrustRemove" Style="{StaticResource BtnBase}" Content="Remove selected"/>
                </StackPanel>
              </StackPanel>
            </Border>

            <Border Style="{StaticResource PanelBox}" Margin="0,0,0,12">
              <StackPanel>
                <TextBlock Text="Real-time protection (v1.7)" FontSize="14" FontWeight="SemiBold"/>
                <TextBlock Text="New downloads and USB drives are checked before you run them. Process starts are checked the moment they happen. Hidden decoy files in Documents, Desktop and Pictures warn you if something starts encrypting your files. The optional hash list downloads known-malware SHA-256 values from abuse.ch MalwareBazaar using your own free Auth-Key (auth.abuse.ch); only a list of hashes is downloaded and nothing about this PC is sent." Foreground="#8A98AD" TextWrapping="Wrap" Margin="0,4,0,12"/>
                <WrapPanel>
                  <Button x:Name="btnSetFiles" Style="{StaticResource BtnSm}" Content="Watch new downloads and USB drives: on"/>
                  <Button x:Name="btnSetProcWatch" Style="{StaticResource BtnSm}" Content="Process start watch: on"/>
                  <Button x:Name="btnSetCanary" Style="{StaticResource BtnSm}" Content="Ransomware canary files: on"/>
                  <Button x:Name="btnSetFeed" Style="{StaticResource BtnSm}" Content="Hash list auto-update: off"/>
                </WrapPanel>
                <TextBlock x:Name="txtFeedInfo" Text="" Foreground="#8A98AD" TextWrapping="Wrap" Margin="0,2,0,8"/>
                <StackPanel Orientation="Horizontal">
                  <TextBox x:Name="txtFeedKey" Width="320" Margin="0,0,8,0"/>
                  <Button x:Name="btnFeedSaveKey" Style="{StaticResource BtnBase}" Content="Save Auth-Key"/>
                  <Button x:Name="btnFeedNow" Style="{StaticResource BtnBase}" Content="Update hash list now"/>
                </StackPanel>
              </StackPanel>
            </Border>

            <Border Style="{StaticResource PanelBox}">
              <StackPanel>
                <TextBlock Text="Baseline and app" FontSize="14" FontWeight="SemiBold"/>
                <TextBlock Text="Logs are limited to 1 MB each; the oldest lines are dropped automatically. Reset baseline accepts the current accounts, exclusions and Remote Desktop state as normal." Foreground="#8A98AD" TextWrapping="Wrap" Margin="0,4,0,12"/>
                <StackPanel Orientation="Horizontal">
                  <Button x:Name="btnBaselineReset" Style="{StaticResource BtnBase}" Content="Reset baseline"/>
                  <Button x:Name="btnExitApp" Style="{StaticResource BtnDanger}" Content="Exit completely"/>
                </StackPanel>
              </StackPanel>
            </Border>
          </StackPanel>
        </ScrollViewer>

      </Grid>
    </Grid>

    <!-- Activity -->
    <Border Grid.Row="3" Background="#080B12" BorderBrush="#1F2A3C" BorderThickness="0,1,0,0" Padding="22,8">
      <Grid>
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
        </Grid.RowDefinitions>
        <TextBlock Text="Activity" Foreground="#8A98AD" FontWeight="SemiBold" Margin="0,0,0,4"/>
        <TextBox x:Name="txtActivity" Grid.Row="1" IsReadOnly="True" FontFamily="Cascadia Mono, Consolas" FontSize="11" Background="#080B12" BorderThickness="0" Foreground="#9FB3C8" Padding="0" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap"/>
      </Grid>
    </Border>

    <Border Grid.Row="4" Background="#0D1320" BorderBrush="#1F2A3C" BorderThickness="0,1,0,0" Padding="22,7">
      <TextBlock x:Name="txtStatus" Text="Ready" Foreground="#8A98AD" FontSize="11.5"/>
    </Border>
  </Grid>
</Window>
'@

# ----------------------------------------------------------------------
#  10. WIRING
# ----------------------------------------------------------------------
function Show-Page {
    param([string]$Name)
    foreach ($p in @('Findings', 'Processes', 'Network', 'Startup', 'Recent', 'Quarantine', 'Logs', 'Settings')) {
        $el = $script:UI['page' + $p]
        if ($p -eq $Name) { $el.Visibility = [System.Windows.Visibility]::Visible } else { $el.Visibility = [System.Windows.Visibility]::Collapsed }
    }
    if ($Name -eq 'Quarantine') { Update-QuarantineGrid }
    if ($Name -eq 'Logs') { Update-LogView }
    if ($Name -eq 'Settings') { Update-SettingsView }
}

function Set-ToggleStyle {
    param($Button, [bool]$On)
    if ($On) {
        $Button.Background = (New-Brush '#0F2E25')
        $Button.BorderBrush = (New-Brush '#3DDC97')
    } else {
        $Button.Background = (New-Brush '#162033')
        $Button.BorderBrush = (New-Brush '#26344A')
    }
}

function Update-Toggles {
    $ui = $script:UI
    if ($script:AutoOn) { $ui.btnAuto.Content = 'Auto monitor: on' } else { $ui.btnAuto.Content = 'Auto monitor: off' }
    Set-ToggleStyle $ui.btnAuto $script:AutoOn
    $ui.btnInterval.Content = ('Every {0} s' -f $script:Interval)
    if ($script:SafeMode) { $ui.btnSafe.Content = 'Safe protection: on' } else { $ui.btnSafe.Content = 'Safe protection: off' }
    Set-ToggleStyle $ui.btnSafe $script:SafeMode
}

function Update-RecentButtons {
    $ui = $script:UI
    $ui.btnRecentWindow.Content = ('Created in the last: {0}' -f $script:RecentLabels[$script:RecentIdx])
    if ($script:RecentPrograms) { $ui.btnRecentType.Content = 'Programs and scripts' } else { $ui.btnRecentType.Content = 'All file types' }
}

function Initialize-Window {
    [xml]$xaml = $script:XamlText
    $reader = New-Object System.Xml.XmlNodeReader $xaml
    $script:Window = [Windows.Markup.XamlReader]::Load($reader)
    foreach ($m in [regex]::Matches($script:XamlText, 'x:Name="(\w+)"')) {
        $n = $m.Groups[1].Value
        $script:UI[$n] = $script:Window.FindName($n)
    }
    $ui = $script:UI

    # navigation
    $ui.navFindings.Add_Checked({ Invoke-Safe { Show-Page 'Findings' } })
    $ui.navProcesses.Add_Checked({ Invoke-Safe { Show-Page 'Processes' } })
    $ui.navNetwork.Add_Checked({ Invoke-Safe { Show-Page 'Network' } })
    $ui.navStartup.Add_Checked({ Invoke-Safe { Show-Page 'Startup' } })
    $ui.navRecent.Add_Checked({ Invoke-Safe { Show-Page 'Recent' } })
    $ui.navQuarantine.Add_Checked({ Invoke-Safe { Show-Page 'Quarantine' } })
    $ui.navLogs.Add_Checked({ Invoke-Safe { Show-Page 'Logs' } })
    $ui.navSettings.Add_Checked({ Invoke-Safe { Show-Page 'Settings' } })

    # control bar
    $ui.btnScan.Add_Click({ Invoke-Safe { Start-Scan } })
    $ui.btnAuto.Add_Click({ Invoke-Safe {
        $script:AutoOn = (-not $script:AutoOn)
        if ($script:AutoOn) { $script:NextScan = Get-Date }
        Update-Toggles
        Save-Settings
        Write-ActionLog ('Auto monitor ' + $(if ($script:AutoOn) { 'on' } else { 'off' }))
    } })
    $ui.btnInterval.Add_Click({ Invoke-Safe {
        $opts = @(10, 20, 30, 60)
        $i = [Array]::IndexOf($opts, $script:Interval)
        $script:Interval = [int]$opts[($i + 1) % $opts.Count]
        $script:NextScan = (Get-Date).AddSeconds($script:Interval)
        Update-Toggles
        Save-Settings
    } })
    $ui.btnSafe.Add_Click({ Invoke-Safe {
        $script:SafeMode = (-not $script:SafeMode)
        Update-Toggles
        Save-Settings
        if ($script:SafeMode) {
            Write-ActionLog 'Safe protection on: high findings with a program file get a reversible firewall block'
        } else {
            Write-ActionLog 'Safe protection off'
        }
    } })
    $ui.btnDefScan.Add_Click({ Invoke-Safe { Start-DefenderQuick } })
    $ui.btnCut.Add_Click({ Invoke-Safe { Set-InternetCut } })
    $ui.btnLock.Add_Click({ Invoke-Safe { Lock-Screen } })
    $ui.btnLockdown.Add_Click({ Invoke-Safe {
        if (Confirm-Box ('Full lockdown cuts the internet and locks the screen.' + [Environment]::NewLine + 'After you unlock, press Restore internet to reconnect.')) {
            if (@($script:NetCutNames).Count -eq 0) { Set-InternetCut }
            Lock-Screen
        }
    } })

    # findings page
    $ui.gridFindings.Add_SelectionChanged({ Invoke-Safe { Update-FindingDetails } })
    $ui.btnActStop.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) { [void](Stop-ThreatProcess $t); Start-Scan }
    } })
    $ui.btnActBlock.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) { [void](Block-ThreatNetwork $t) }
    } })
    $ui.btnActQuar.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) { [void](Remove-ThreatFile $t 'Quarantine'); Start-Scan }
    } })
    $ui.btnActStopQuar.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) {
            [void](Stop-ThreatProcess $t)
            Start-Sleep -Milliseconds 800
            [void](Remove-ThreatFile $t 'Quarantine')
            Start-Scan
        }
    } })
    $ui.btnActDel.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) { [void](Remove-ThreatFile $t 'Delete'); Start-Scan }
    } })
    $ui.btnActDetails.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) {
            Set-WaitCursor $true
            try { $text = Get-ThreatDetailsText $t } finally { Set-WaitCursor $false }
            Show-TextWindow 'Finding details' $text
        }
    } })
    $ui.btnActDefFile.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) { Start-DefenderFileScan ([string]$t.Path) }
    } })
    $ui.btnActOpen.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) { Open-FileLocation $t.Path }
    } })
    $ui.btnActFix.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) { Invoke-PersistenceFix $t; Start-Scan }
    } })
    $ui.btnActTrust.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) {
            # Files are trusted by SHA-256 fingerprint, not only by name
            $hash = ''
            if ($t.Path -and (Test-Path -LiteralPath $t.Path -PathType Leaf)) {
                Set-WaitCursor $true
                try { $hash = Get-FileSha256 $t.Path } finally { Set-WaitCursor $false }
            }
            $msg = 'Trust this finding? It will not be reported again.'
            if ($hash) { $msg = 'Trust this finding? It will not be reported again unless the file changes (its SHA-256 fingerprint is saved).' }
            if (Confirm-Box ($msg + [Environment]::NewLine + $t.Title)) {
                Add-IgnoreKey $t.Key $hash
                if ($hash) {
                    Write-ActionLog ('Trusted: {0} (SHA256 {1}...)' -f $t.Title, $hash.Substring(0, 16))
                } else {
                    Write-ActionLog ('Trusted: ' + $t.Title)
                }
                Start-Scan
            }
        }
    } })
    $ui.btnTrustAll.Add_Click({ Invoke-Safe { Invoke-TrustAll } })
    $ui.btnActCopy.Add_Click({ Invoke-Safe {
        $t = Get-SelectedFinding
        if ($t) { Copy-ThreatInfo $t }
    } })

    # processes page
    $ui.txtProcFilter.Add_TextChanged({ Invoke-Safe { Update-ProcGrid } })
    $ui.btnProcStop.Add_Click({ Invoke-Safe {
        $r = $script:UI.gridProc.SelectedItem
        if (-not $r) { Write-Log 'Select a process first.' 'WARN'; return }
        if (Confirm-Box ('Stop {0} (PID {1})?' -f $r.Name, $r.ProcId)) {
            [void](Stop-ThreatProcess $r -SingleOnly)
            Start-Scan
        }
    } })
    $ui.btnProcOpen.Add_Click({ Invoke-Safe {
        $r = $script:UI.gridProc.SelectedItem
        if ($r) { Open-FileLocation $r.Path } else { Write-Log 'Select a process first.' 'WARN' }
    } })

    # network page
    $ui.txtNetFilter.Add_TextChanged({ Invoke-Safe { Update-NetGrid } })
    $ui.btnNetBlock.Add_Click({ Invoke-Safe {
        $r = $script:UI.gridNet.SelectedItem
        if (-not $r) { Write-Log 'Select a connection first.' 'WARN'; return }
        if (Confirm-Box ('Block {0} from the network? You can undo this from Logs and reports.' -f $r.Name)) {
            [void](Block-ThreatNetwork $r)
        }
    } })
    $ui.btnNetOpen.Add_Click({ Invoke-Safe {
        $r = $script:UI.gridNet.SelectedItem
        if ($r) { Open-FileLocation $r.Path } else { Write-Log 'Select a connection first.' 'WARN' }
    } })

    # startup page
    $ui.btnStartupFix.Add_Click({ Invoke-Safe {
        $r = $script:UI.gridStartup.SelectedItem
        if (-not $r) { Write-Log 'Select a startup item first.' 'WARN'; return }
        Invoke-PersistenceFix $r
        Start-Scan
    } })
    $ui.btnStartupOpen.Add_Click({ Invoke-Safe {
        $r = $script:UI.gridStartup.SelectedItem
        if ($r) { Open-FileLocation $r.Path } else { Write-Log 'Select a startup item first.' 'WARN' }
    } })

    # recent files page
    $ui.btnRecentWindow.Add_Click({ Invoke-Safe {
        $script:RecentIdx = ($script:RecentIdx + 1) % $script:RecentMinutes.Count
        Update-RecentButtons
    } })
    $ui.btnRecentType.Add_Click({ Invoke-Safe {
        $script:RecentPrograms = (-not $script:RecentPrograms)
        Update-RecentButtons
    } })
    $ui.btnRecentScan.Add_Click({ Invoke-Safe { Start-RecentScan } })
    $ui.btnRecentQuar.Add_Click({ Invoke-Safe { Invoke-RecentAction 'Quarantine' } })
    $ui.btnRecentDel.Add_Click({ Invoke-Safe { Invoke-RecentAction 'Delete' } })
    $ui.btnRecentOpen.Add_Click({ Invoke-Safe {
        $r = $script:UI.gridRecent.SelectedItem
        if ($r) { Open-FileLocation $r.Path } else { Write-Log 'Select a file first.' 'WARN' }
    } })

    # quarantine page
    $ui.btnQuarRestore.Add_Click({ Invoke-Safe { Restore-Quarantined } })
    $ui.btnQuarPurge.Add_Click({ Invoke-Safe { Remove-Quarantined } })
    $ui.btnQuarRefresh.Add_Click({ Invoke-Safe { Update-QuarantineGrid } })
    $ui.btnQuarFolder.Add_Click({ Invoke-Safe { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"{0}"' -f $script:QuarantineDir) } })

    # logs page
    $ui.btnLogEvents.Add_Click({ Invoke-Safe { $script:LogMode = 'events'; Update-LogView } })
    $ui.btnLogActions.Add_Click({ Invoke-Safe { $script:LogMode = 'actions'; Update-LogView } })
    $ui.btnLogRefresh.Add_Click({ Invoke-Safe { Update-LogView } })
    $ui.btnReport.Add_Click({ Invoke-Safe { Export-HtmlReport } })
    $ui.btnFirewall.Add_Click({ Invoke-Safe {
        $rules = @(Get-NetFirewallRule -DisplayName 'Mesh_*' -ErrorAction SilentlyContinue)
        if ($rules.Count -eq 0) { Write-Log 'There are no firewall blocks made by this app.' 'INFO'; return }
        if (Confirm-Box ('Remove {0} firewall rule(s) created by this app?' -f $rules.Count)) {
            foreach ($r in $rules) { Remove-NetFirewallRule -DisplayName $r.DisplayName -ErrorAction SilentlyContinue }
            $script:AutoBlocked.Clear()
            Write-ActionLog ('Removed {0} firewall rule(s)' -f $rules.Count)
        }
    } })
    $ui.btnClearTrust.Add_Click({ Invoke-Safe {
        if (Confirm-Box 'Clear the trusted list? Trusted findings will be reported again.') {
            $script:TrustMap.Clear()
            try { Remove-Item -LiteralPath $script:IgnoreFile -Force -ErrorAction SilentlyContinue } catch {}
            Write-ActionLog 'Trusted list cleared'
            Start-Scan
        }
    } })
    $ui.btnOpenData.Add_Click({ Invoke-Safe { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"{0}"' -f $script:DataDir) } })

    # settings page
    $ui.btnSetDefender.Add_Click({ Invoke-Safe { $script:WatchDefender = (-not $script:WatchDefender); Save-Settings; Update-SettingsView; Start-Scan } })
    $ui.btnSetAccounts.Add_Click({ Invoke-Safe { $script:WatchAccounts = (-not $script:WatchAccounts); Save-Settings; Update-SettingsView; Start-Scan } })
    $ui.btnSetRdp.Add_Click({ Invoke-Safe { $script:WatchRdp = (-not $script:WatchRdp); Save-Settings; Update-SettingsView; Start-Scan } })
    $ui.btnSetLogons.Add_Click({ Invoke-Safe { $script:WatchLogons = (-not $script:WatchLogons); Save-Settings; Update-SettingsView; Start-Scan } })
    $ui.btnSetLogonLimit.Add_Click({ Invoke-Safe {
        $opts = @(3, 5, 10, 20)
        $i = [Array]::IndexOf($opts, [int]$script:LogonLimit)
        $script:LogonLimit = [int]$opts[($i + 1) % $opts.Count]
        Save-Settings
        Update-SettingsView
    } })
    $ui.btnSetCpu.Add_Click({ Invoke-Safe {
        $opts = @(50, 70, 85, 95)
        $i = [Array]::IndexOf($opts, [int]$script:CpuLimit)
        $script:CpuLimit = [int]$opts[($i + 1) % $opts.Count]
        Save-Settings
        Update-SettingsView
    } })
    $ui.btnSetQuiet.Add_Click({ Invoke-Safe { $script:QuietMode = (-not $script:QuietMode); Save-Settings; Update-SettingsView } })
    $ui.btnSetPause.Add_Click({ Invoke-Safe { $script:PauseInGames = (-not $script:PauseInGames); Save-Settings; Update-SettingsView } })
    $ui.btnSetTray.Add_Click({ Invoke-Safe { $script:TrayOnClose = (-not $script:TrayOnClose); Save-Settings; Update-SettingsView } })
    $ui.btnSetFiles.Add_Click({ Invoke-Safe { $script:WatchFiles = (-not $script:WatchFiles); Save-Settings; Update-SettingsView } })
    $ui.btnSetProcWatch.Add_Click({ Invoke-Safe {
        $script:WatchProcStart = (-not $script:WatchProcStart)
        if ($script:WatchProcStart) { Initialize-ProcWatch } else { Stop-ProcWatch }
        Save-Settings
        Update-SettingsView
    } })
    $ui.btnSetCanary.Add_Click({ Invoke-Safe {
        $script:WatchCanary = (-not $script:WatchCanary)
        if ($script:WatchCanary) {
            Initialize-Canaries
            Write-ActionLog 'Ransomware canary files created (hidden, in Documents, Desktop and Pictures)'
        } else {
            Remove-Canaries
            Write-ActionLog 'Ransomware canary files removed'
        }
        Save-Settings
        Update-SettingsView
    } })
    $ui.btnSetFeed.Add_Click({ Invoke-Safe {
        $script:HashFeed = (-not $script:HashFeed)
        if ($script:HashFeed) { $script:NextFeed = Get-Date }
        Save-Settings
        Update-SettingsView
    } })
    $ui.btnFeedSaveKey.Add_Click({ Invoke-Safe {
        $k = ([string]$script:UI.txtFeedKey.Text).Trim()
        if ($k -notmatch '^[A-Za-z0-9_\-]{8,128}$') { Write-Log 'That does not look like an Auth-Key (letters and digits only).' 'WARN'; return }
        Set-Content -LiteralPath $script:FeedKeyFile -Value $k -Encoding ASCII
        try { & icacls.exe $script:FeedKeyFile '/inheritance:r' '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null } catch {}
        $script:UI.txtFeedKey.Text = ''
        Write-ActionLog 'abuse.ch Auth-Key saved (readable only by Administrators and SYSTEM)'
        Update-SettingsView
    } })
    $ui.btnFeedNow.Add_Click({ Invoke-Safe { Start-FeedUpdate -Manual } })
    $ui.btnTrustAdd.Add_Click({ Invoke-Safe {
        $n = ([string]$script:UI.txtTrustAdd.Text).Trim().ToLowerInvariant()
        if ($n.EndsWith('.exe')) { $n = $n.Substring(0, $n.Length - 4) }
        if (-not $n) { Write-Log 'Type a program name first (for example: myapp).' 'WARN'; return }
        if ($script:TrustedList -contains $n) { Write-Log ('{0} is already in the trusted list.' -f $n) 'INFO'; return }
        $script:TrustedList = @($script:TrustedList + $n)
        $script:UI.txtTrustAdd.Text = ''
        Save-Settings
        Update-SettingsView
        Write-ActionLog ('Trusted program name added: ' + $n)
        Start-Scan
    } })
    $ui.btnTrustRemove.Add_Click({ Invoke-Safe {
        $sel = [string]$script:UI.lstTrusted.SelectedItem
        if (-not $sel) { Write-Log 'Select a name in the list first.' 'WARN'; return }
        $script:TrustedList = @($script:TrustedList | Where-Object { $_ -ne $sel })
        Save-Settings
        Update-SettingsView
        Write-ActionLog ('Trusted program name removed: ' + $sel)
        Start-Scan
    } })
    $ui.btnBaselineReset.Add_Click({ Invoke-Safe {
        if (Confirm-Box ('Reset the baseline?' + [Environment]::NewLine + 'The current Defender exclusions, user accounts, administrators and Remote Desktop state become the new normal.')) {
            try { Remove-Item -LiteralPath $script:BaselineFile -Force -ErrorAction SilentlyContinue } catch {}
            Write-ActionLog 'Baseline reset'
            Start-Scan
        }
    } })
    $ui.btnSetAutostart.Add_Click({ Invoke-Safe {
        $want = (-not (Test-AutostartOn))
        $err = Set-Autostart $want
        if ($err) {
            Write-Log ('Start with Windows change failed: ' + $err) 'ERROR'
            [void][System.Windows.MessageBox]::Show($script:Window, ('Could not change Start with Windows:' + [Environment]::NewLine + $err), 'Mesh Security Monitor', [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Warning)
        } elseif ($want) {
            Write-ActionLog 'Start with Windows turned on (scheduled task MeshSecurityMonitor, runs hidden in the tray at sign-in)'
        } else {
            Write-ActionLog 'Start with Windows turned off (scheduled task removed)'
        }
        Update-SettingsView
    } })
    $ui.btnExitApp.Add_Click({ Invoke-Safe { Exit-App } })

    Update-Toggles
    Update-RecentButtons
    Update-FindingDetails
    Update-SettingsView

    # timers + lifecycle
    $script:PollTimer = New-Object System.Windows.Threading.DispatcherTimer
    $script:PollTimer.Interval = [TimeSpan]::FromMilliseconds(250)
    $script:PollTimer.Add_Tick({ Invoke-Safe { Invoke-PollTick } })

    $script:Window.Add_ContentRendered({ Invoke-Safe {
        Write-Log 'Mesh Security Monitor is running. Nothing changes unless you press a button.' 'INFO'
        $script:NextScan = Get-Date
        $script:WatchSince = Get-Date
        if ($script:WatchProcStart) { Initialize-ProcWatch }
        if ($script:WatchCanary) { Invoke-Safe { Initialize-Canaries } }
        if ($script:HashFeed) { $script:NextFeed = (Get-Date).AddSeconds(30) }
        $script:PollTimer.Start()
        Start-Scan
    } })
    $script:Window.Add_Closing({
        param($sender, $e)
        # Close button hides the window to the tray; the monitor keeps running.
        if ($script:TrayOnClose -and (-not $script:Exiting)) {
            try {
                $e.Cancel = $true
                $script:Window.Hide()
                if ((-not $script:TrayTipShown) -and $script:Notify) {
                    $script:TrayTipShown = $true
                    $script:Notify.ShowBalloonTip(4000, 'Mesh Security Monitor', 'Still watching in the background. Double-click the tray icon to open it, or right-click it to exit.', [System.Windows.Forms.ToolTipIcon]::Info)
                }
            } catch {}
            return
        }
        try { if (@($script:NetCutNames).Count -gt 0) { Restore-Internet } } catch {}
        try { $script:PollTimer.Stop() } catch {}
        try { Stop-ProcWatch } catch {}
        Stop-Notifier
    })
    $script:Window.Add_Closed({ try { $script:App.Shutdown() } catch {} })
}

function Start-MeshApp {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms, System.Drawing
    # Run below normal priority so games and other programs always get the CPU first
    try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch {}
    Initialize-Native
    Initialize-Storage
    Import-Settings
    Import-IgnoreList
    Initialize-Notifier
    $script:ScanRS = New-CoreRunspace
    $script:FileRS = New-CoreRunspace
    $script:MiscRS = New-PlainRunspace
    $script:WatchRS = New-CoreRunspace
    $script:ProcRS = New-CoreRunspace
    $script:App = New-Object System.Windows.Application
    $script:App.ShutdownMode = [System.Windows.ShutdownMode]::OnExplicitShutdown
    $script:App.Add_SessionEnding({ $script:Exiting = $true })
    Initialize-Window
    [void]$script:App.Run($script:Window)
    foreach ($rs in @($script:ScanRS, $script:FileRS, $script:MiscRS, $script:WatchRS, $script:ProcRS)) {
        try { $rs.CloseAsync() } catch {}
    }
}

# ----------------------------------------------------------------------
#  START
# ----------------------------------------------------------------------
# Only one copy at a time (manual start + autostart must not double up)
try {
    $createdNew = $false
    $script:InstanceMutex = New-Object System.Threading.Mutex($true, 'Global\MeshSecurityMonitor_SingleInstance', [ref]$createdNew)
    if (-not $createdNew) {
        try {
            Add-Type -AssemblyName PresentationFramework
            [void][System.Windows.MessageBox]::Show('Mesh Security Monitor is already running. Look for its icon in the system tray (the ^ arrow near the clock).', 'Mesh Security Monitor', [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Information)
        } catch {}
        [Environment]::Exit(0)
    }
} catch {}

try {
    Start-MeshApp
} catch {
    $msg = $_.Exception.Message + [Environment]::NewLine + [Environment]::NewLine + $_.ScriptStackTrace
    try { Set-Content -LiteralPath (Join-Path $env:TEMP 'MeshSecurityMonitor_error.txt') -Value $msg } catch {}
    try {
        Add-Type -AssemblyName PresentationFramework
        [void][System.Windows.MessageBox]::Show($msg, 'Mesh Security Monitor - startup error', [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Error)
    } catch {}
}
Stop-Notifier
[Environment]::Exit(0)
