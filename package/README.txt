IO Store laptop package (Info Origin IT)
=========================================

This folder is the IO Store package for Windows 10 and 11 laptops (64-bit).
Everything it needs is inside: its own Python, the agent and the IO Store app.

Files
  install.ps1                 install or update (run as SYSTEM by Intune, or as administrator)
  uninstall.ps1               remove (keeps the laptop's registration unless -RemoveData)
  detect.ps1                  Intune detection rule
  IOStore-Watchdog.ps1        the watchdog (install.ps1 puts it in C:\ProgramData\IOStore\Package)
  IOStore-<version>.zip       the program
  IOStore-<version>.zip.sha256  its fingerprint (install.ps1 checks it)

Intune (Win32 app), made from this folder with Microsoft's IntuneWinAppUtil.exe, setup file install.ps1:
  Install command    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
  Uninstall command  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
  Install behavior   System
  Device restart     No specific action
  Return codes       0 success, 1 failed
  Detection rule     custom script: detect.ps1 (32-bit: No, signature check: No)
  No code: each laptop joins the server by itself. Its agent signs the server's challenge with the laptop's
  Windows device certificate (Microsoft Entra ID); the server checks it with Microsoft (Device.Read.All) and
  the laptop joins at once. A laptop that can't prove it (not joined to Entra ID, not in Intune) waits in the
  admin panel, Devices, Waiting to join, until IT allows it. Nothing expires.

By hand (PowerShell opened as administrator, in this folder):
  powershell -ExecutionPolicy Bypass -File .\install.ps1
  powershell -ExecutionPolicy Bypass -File .\uninstall.ps1

On the laptop after install
  C:\Program Files\IO Store              the program (people may read and run it, not change it)
  C:\ProgramData\IOStore\Agent           the agent's data: registration, key, logs (SYSTEM and Administrators only)
  C:\ProgramData\IOStore\Package         protected package copy, fingerprints, watchdog, install.log
  C:\ProgramData\IOStore\Watchdog        watchdog.log
  Service       "IO Store Agent" (IOStoreAgent), SYSTEM, automatic, restarts after 5 s / 30 s / 60 s on failure
  Task          \IO Store\IO Store Watchdog, SYSTEM, every 5 minutes and 2 minutes after start-up
  Registry      HKLM\SOFTWARE\IOStore (version, paths, fingerprints, Broken)
  App           Start menu and desktop "IO Store", and at sign-in (the small icon next to the clock)

How it keeps itself working
  - The agent restarts its own parts, repairs its files and restarts itself when stuck (activity log).
  - Windows restarts the service when it ends with an error.
  - The service starts the IO Store app again for a person whose app stopped (agent log only; IT is
    told when the app does not come up after 4 starts in an hour).
  - The watchdog puts changed or missing program files back, sets up the service again, starts it, restarts
    an agent that does not answer, and puts the app back in the Start menu and at sign-in.
  - When the watchdog cannot repair the laptop 3 times in a row, Intune's check fails and Intune installs
    the package again.
  - IT gets a Teams alert only when a repair fails or a laptop keeps needing repairs.

Needs: Windows PowerShell 5.1 (in Windows) and PowerShell scripts allowed with -ExecutionPolicy Bypass
(no group policy that forces signed scripts only).
