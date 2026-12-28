================================================================================
DOMAIN LOCKOUT HELPER & ROOT CAUSE INVESTIGATOR (v1.3.0)
Native Windows Domain Administrator Utility (Two Editions)
================================================================================

This project provides TWO standalone native Windows desktop editions so you
can match your workstation environment and enterprise EDR/MDR posture:

1. AccountLockoutHelper.exe (Domain-Joined Zero-EDR Edition)
   - Source: Program-Code.cs + app.manifest | Builder: Build-Executable.cmd
   - Strictly for domain-joined Windows PCs and servers using Integrated
     Windows Authentication only (no multi-domain profiles, no Switch Domain
     button, no DomainCredentialsDialog, no SecureString, no saved creds).
   - Zero P/Invoke (DllImport), zero DPAPI/PBKDF2 vaults, zero System.Security.dll,
     and zero on-host csc.exe self-updater.
   - Header actions: [v1.3.0] -> [GitHub] -> [Dark Mode] -> [Refresh (F5)]

2. AccountLockoutHelper-MultiDomain.exe (Multi-Domain & Credential-Vault Edition)
   - Source: Program-Code-MultiDomain.cs + app.manifest | Builder: Build-MultiDomain.cmd
   - For non-domain-joined workstations, support laptops, jump boxes, or
     multi-forest administration requiring saved encrypted profiles.
   - Uses Windows ProtectedData vaults, optional PBKDF2 Master Passphrase, and
     mpr.dll WNetAddConnection2W/WNetCancelConnection2W (IPC$).
     (CreateProcessWithLogonW was removed.)
   - NOTE: Win32 network/vault APIs in the Multi-Domain Edition may trigger
     strict EDR sensors. Use Edition 1 on monitored endpoints.

================================================================================
HOW TO BUILD & RUN
================================================================================

STEP 1: RUN A BUILD SCRIPT (DOUBLE-CLICK)
-------------------------------------------------------------------
* Domain-Joined Zero-EDR Edition:
  Double-click "Build-Executable.cmd" -> builds AccountLockoutHelper.exe (~2s).

* Multi-Domain & Credential-Vault Edition:
  Double-click "Build-MultiDomain.cmd" -> builds AccountLockoutHelper-MultiDomain.exe (~2s).

STEP 2: RUN THE COMPILED EXECUTABLE
-------------------------------------------------------------------
1. Double-click the generated .exe file.
2. Only that single .exe is needed for portable deployment (copy to a network
   share, USB drive, or Windows 10/11 / Server 2016-2025 host).
3. Defaults to a fast 7-Day Security Log lookback window (configurable: 24h /
   7d / 30d / 90d) and checks GitHub in the background for edition-specific
   updates via the top-left version badge ("v1.3.0" / "Update Available").

MANUAL C# COMPILATION
-----------------------------------------------------------------------
Domain-Joined Zero-EDR Edition:
  %SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /platform:anycpu /optimize+ /win32manifest:app.manifest /out:AccountLockoutHelper.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.DirectoryServices.dll /r:System.DirectoryServices.AccountManagement.dll Program-Code.cs

Multi-Domain Edition:
  %SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /platform:anycpu /optimize+ /win32manifest:app.manifest /out:AccountLockoutHelper-MultiDomain.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.DirectoryServices.dll /r:System.DirectoryServices.AccountManagement.dll /r:System.Security.dll Program-Code-MultiDomain.cs

================================================================================
BUILT-IN FORENSIC CAPABILITIES (BOTH EDITIONS):
================================================================================
* Domain Lockout & Password Policy Auto-Discovery
* Deep User Account Security Profile & Timestamps
* Smoking-Gun Diagnosis Engine ([CONFIRMED STALE CREDENTIALS])
* Account Unlock Accountability (Event 4767 & FGPP / PSO auto-unlock)
* Enterprise 802.1X Wi-Fi / NPS RADIUS Troubleshooting Playbook
* Multi-Event Targeted Forensics (Events 4625, 4771, 4624 [24h cap], 4740,
  4776, 4767, 4724) with prioritized caps & code-driven recommendations
* Safe-Default Confirmation Prompts (No / Cancel) for all user, session,
  computer, profile, vault, and update actions
* Atomic Vault Writes & Sequential-First-DC 1-Strike Guard (Multi-Domain Edition)
* Unified Caller Computers & Client IPs (Standard) / Dual-Box (Multi-Domain)
  with Background Reverse DNS PTR Resolution & Hostname Deduplication
* Targeted Active Directory Computer Object Inspection
* Caller Host ICMP Ping & DNS Resolution
* Remote Session Enumeration (QUSER / QWINSTA / LSM EventLog), Logoff & Reboot
* Instant Account Filter & Configurable Lookback Window (Default: 7 Days)
* Persisted Light / Dark Mode & Hardened GitHub Self-Updater

================================================================================
WHAT EACH FILE IS FOR:
================================================================================
- Build-Executable.cmd           --> Compiles Domain-Joined Zero-EDR Edition
- Program-Code.cs                --> Source for Domain-Joined Zero-EDR Edition
- app.manifest                   --> Windows manifest (asInvoker, v1.3.0.0)
- Build-MultiDomain.cmd          --> Compiles Multi-Domain Edition
- Program-Code-MultiDomain.cs    --> Source for Multi-Domain Edition
- README.md / README.txt         --> Full documentation
- QUICK_START.txt                --> Quick start guide
- SECURITY.md                    --> Security & EDR compliance notes

================================================================================
SECURITY & EDR COMPLIANCE:
================================================================================
AccountLockoutHelper.exe (Domain-Joined Zero-EDR Edition) uses strictly managed
.NET Directory/Eventing APIs with Integrated Windows Authentication only:
  * System.DirectoryServices / System.DirectoryServices.AccountManagement
  * System.Diagnostics.Eventing.Reader (scoped XPath queries)
  * System.Net.NetworkInformation.Ping & System.Net.Dns
  * quser.exe / qwinsta.exe / logoff.exe / shutdown.exe
Zero P/Invoke, zero SecureString/saved creds, zero crypto/DPAPI vaults, zero csc.exe updater.

AccountLockoutHelper-MultiDomain.exe adds ProtectedData, Rfc2898DeriveBytes,
and mpr.dll WNetAddConnection2W/WNetCancelConnection2W for saved multi-domain
profiles and IPC$ authentication. (CreateProcessWithLogonW was removed.)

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
