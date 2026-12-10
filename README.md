# Mesh Security Monitor

A lightweight heuristic security monitor for Windows 10/11, written in PowerShell 5.1 with a dark WPF interface. It watches your PC in real time, explains what it finds, and never stops, blocks, moves or deletes anything unless you press the button yourself.

> **Important:** this tool complements Microsoft Defender. It does not replace an antivirus. Detection is heuristic, so false alarms are possible.

## Install (one line)

Open PowerShell and run:

```powershell
irm https://raw.githubusercontent.com/Mesh2324145/mesh-security-monitor/main/install.ps1 | iex
```

Shorter link:

```powershell
irm is.gd/meshsm | iex
```

What happens:

1. A PowerShell window opens with administrator rights (you approve the Windows UAC prompt). The install command is already on your clipboard: press **Ctrl+V** and **Enter**.
2. The installer downloads the program straight into `C:\Program Files\MeshSecurityMonitor`, a folder only administrators can write to.
3. It checks the file's SHA-256 against the value pinned in `install.ps1`. If it does not match, the file is deleted and nothing runs.
4. The monitor starts hidden in the system tray.

If you already run PowerShell as administrator, the installer skips step 1 and installs directly.

## Features

- **New file and USB watch:** programs and scripts that appear in Downloads, on the Desktop or on a newly plugged-in USB drive are checked before you run them.
- **Process start watch:** every new process is checked the moment it starts, so short-lived programs are not missed.
- **Ransomware canary files:** hidden decoy files in Documents, Desktop and Pictures raise a HIGH alert if they change.
- **Persistence checks:** Run keys, startup folders, scheduled tasks, services, Winlogon, IFEO, AppInit DLLs and WMI subscriptions.
- **Windows Defender integration:** new exclusions, real-time protection turned off, Tamper Protection, old definitions, and what Defender itself detected.
- **System hardening watch:** firewall or UAC turned off, cleared event logs, new accounts and administrators, Remote Desktop, failed sign-ins.
- **Script content scan:** looks inside scripts for download, obfuscation and credential-theft patterns.
- **Optional known-malware hash list:** downloads SHA-256 values from abuse.ch MalwareBazaar using your own free Auth-Key. Off by default; only hashes are downloaded and nothing about your PC is sent.
- **Quiet in games:** scans pause and alerts are held while a full-screen app runs.

Findings are rated HIGH, MEDIUM or LOW. Every action (stop, block, quarantine, delete, fix) is a button you press, and files can be trusted by SHA-256 fingerprint so a replaced file is reported again.

## Security model

- The monitor only acts when you press a button. The optional *Safe protection* mode adds reversible firewall blocks only.
- The installer verifies the downloaded file against a pinned SHA-256 before anything runs.
- The installer never stores the program in a user-writable folder such as `%TEMP%`.
- Data (settings, trust list, logs, quarantine) is stored in `C:\ProgramData\MeshSecurityMonitor`. Do not publish this folder: it can contain your abuse.ch Auth-Key.

## Notes

- Microsoft Defender may occasionally flag security scripts as suspicious (a heuristic false positive). If that happens, check the exact file and path in Windows Security > Protection history before allowing anything.
- Requires Windows PowerShell 5.1 (included with Windows 10/11) and administrator rights.

## Remove

1. Tray icon > **Exit completely**.
2. In the app, turn off **Settings > Start with Windows** and **Ransomware canary files** (this removes the scheduled task and the decoy files).
3. Delete `C:\Program Files\MeshSecurityMonitor` and, if you want, `C:\ProgramData\MeshSecurityMonitor`.

---

## بالعربي

مراقب أمني خفيف لويندوز بواجهة داكنة. يراقب الملفات الجديدة وأجهزة USB وتشغيل العمليات لحظياً، ويضع ملفات كناري مخفية للتنبيه من الفدية، ويفحص الاستمرارية وحالة Defender. لا يحذف ولا يوقف ولا يحجر أي شيء إلا إذا ضغطت الزر بنفسك. هو مكمّل لـ Defender وليس بديلاً عنه.

للتثبيت، افتح PowerShell والصق الأمر في قسم Install أعلاه. ويتحقق المثبّت من بصمة الملف (SHA-256) قبل أي تشغيل.
