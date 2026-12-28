================================================================================
DOMAIN LOCKOUT HELPER & ROOT CAUSE INVESTIGATOR (v1.3.0)
Native Windows Domain Administrator Utility
================================================================================

A standalone, zero-installation native Windows desktop tool for investigating,
diagnosing, and remediating Active Directory user account lockouts on
domain-joined Windows PCs and servers.

- Executable: AccountLockoutHelper.exe
- Source:     Program-Code.cs + app.manifest
- Builder:    Build-Executable.cmd (or manual GitHub Actions release build)
- Auth Model: Integrated Windows Authentication only (zero saved credentials,
              zero P/Invoke, zero System.Security.dll, zero on-host csc.exe
              self-updater).
- Toolbar:    [v1.3.0] -> [GitHub] -> [Dark Mode] -> [Refresh (F5)]

================================================================================
HOW TO BUILD & RUN
================================================================================

OPTION A: COMPILE & DOWNLOAD FROM GITHUB RELEASES (MANUAL ACTION)
-------------------------------------------------------------------
No GitHub Actions run automatically. To build on GitHub:
1. Open the repository's Actions tab on GitHub.
2. Select "Build & Publish Release (Manual)" and click "Run workflow".
3. Download AccountLockoutHelper.exe and SHA256SUMS.txt from Releases
   (or from the workflow run's Artifacts).

OPTION B: COMPILE LOCALLY ON WINDOWS
-------------------------------------------------------------------
1. Double-click "Build-Executable.cmd" -> builds AccountLockoutHelper.exe (~2s).
2. Copy ONLY AccountLockoutHelper.exe anywhere you need it (network share,
   USB drive, or domain-joined Windows 10/11 / Server 2016-2025 host).
3. Defaults to a fast 7-Day Security Log lookback window (configurable: 24h /
   7d / 30d / 90d) and checks GitHub in the background for updates via the
   top-left version badge ("v1.3.0" / "Update Available").

MANUAL C# COMPILATION
-----------------------------------------------------------------------
  %SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /platform:anycpu /optimize+ /win32manifest:app.manifest /out:AccountLockoutHelper.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.DirectoryServices.dll /r:System.DirectoryServices.AccountManagement.dll Program-Code.cs

================================================================================
BUILT-IN FORENSIC CAPABILITIES:
================================================================================
* Domain Lockout & Password Policy Auto-Discovery
* Deep User Account Security Profile & Timestamps
* Smoking-Gun Diagnosis Engine ([CONFIRMED STALE CREDENTIALS])
* Account Unlock Accountability (Event 4767 & FGPP / PSO auto-unlock)
* Enterprise 802.1X Wi-Fi / NPS RADIUS Troubleshooting Playbook
* Multi-Event Targeted Forensics (Events 4625, 4771, 4624 [24h cap], 4740,
  4776, 4767, 4724) with prioritized caps & code-driven recommendations
* Safe-Default Confirmation Prompts (No / Cancel) for all user, session,
  computer, and update actions
* Unified Caller Computers & Client IPs List Box with Background Reverse DNS
  PTR Resolution & Hostname Deduplication
* Targeted Active Directory Computer Object Inspection
* Caller Host ICMP Ping & DNS Resolution
* Remote Session Enumeration (QUSER / QWINSTA / LSM EventLog), Logoff & Reboot
* Instant Account Filter & Configurable Lookback Window (Default: 7 Days)
* Persisted Light / Dark Mode & Hardened GitHub Self-Updater

================================================================================
WHAT EACH FILE IS FOR:
================================================================================
- Build-Executable.cmd                  --> Compiles AccountLockoutHelper.exe
- Program-Code.cs                       --> Pure C# source code
- app.manifest                          --> Windows manifest (asInvoker, v1.3.0.0)
- .github/workflows/build-release.yml   --> Manual GitHub Actions release build
- README.md / README.txt                --> Full documentation
- QUICK_START.txt                       --> Quick start guide
- SECURITY.md                           --> Security & EDR compliance notes

================================================================================
SECURITY & EDR COMPLIANCE:
================================================================================
AccountLockoutHelper.exe uses strictly managed .NET Directory/Eventing APIs
with Integrated Windows Authentication only:
  * System.DirectoryServices / System.DirectoryServices.AccountManagement
  * System.Diagnostics.Eventing.Reader (scoped XPath queries)
  * System.Net.NetworkInformation.Ping & System.Net.Dns
  * quser.exe / qwinsta.exe / logoff.exe / shutdown.exe
Zero P/Invoke, zero SecureString/saved creds, zero crypto vaults, zero csc.exe
self-compilation. Only DarkMode and LastGitHubRepo UI settings are stored.

================================================================================
DISCLAIMER & LIMITATION OF LIABILITY:
================================================================================
USE ENTIRELY AT YOUR OWN RISK. THIS SOFTWARE IS PROVIDED "AS IS" WITHOUT
WARRANTY OF ANY KIND.
1. UNIVERSAL BLANKET ZERO LIABILITY: The author accepts ABSOLUTELY ZERO
   LIABILITY OR RESPONSIBILITY WHATSOEVER for ANY AND ALL ACTIONS,
   operations, errors, or outcomes this program could possibly perform, trigger,
   or cause at any time. You assume 100% of all risk.
2. OPERATOR RESPONSIBILITY: It is the sole responsibility of the administrator
   running this tool to inspect all source code, understand every action, and
   test in an isolated lab before executing in any live environment.
3. NO SUPPORT / NO SLA: Provided strictly "take it or leave it".
================================================================================
LICENSE & COMMERCIAL USE POLICY:
================================================================================
Licensed under Apache License, Version 2.0.
If any part of this code is used in paid or commercial software, post a quick
shout-out on the GitHub repository (Discussions or Issues) naming your product.
================================================================================
