# Domain Account Lockout Helper & Root Cause Investigator

A domain-agnostic, zero-installation administrative troubleshooting tool for Enterprise Windows Active Directory environments. Built specifically for Domain Administrators, Systems Engineers, and IT Support Staff to rapidly investigate, diagnose, and remediate user account lockouts.

### Application User Interface (Light & Dark Mode)

| Light Mode Interface | Dark Mode Interface |
| :---: | :---: |
| ![Light Mode](screenshot.png) | ![Dark Mode](screenshot-dark.png) |

---

## Maintenance, Liability & Commercial Policy

- **Strictly "As-Is" Basis:** This software is provided without warranty of any kind. The author is under zero obligation to provide technical support, maintenance, bug fixes, or security patches. Issues and pull requests are handled entirely at the author's discretion.
- **Complete Zero Liability:** The operator and organization executing this tool assume 100% of all operational, legal, and financial risk. The author and contributors accept absolute zero liability for any outcomes, errors, account locks, reboots, or system disruptions.
- **Commercial Usage & Attribution:** You are free to use and distribute this software. However, if any part of this code is incorporated into a **paid or commercial software product**, a public attribution/shout-out must be posted on the official GitHub repository (via Discussions or an Issue).

---

## Two Editions (v1.3.0)

Choose the edition that matches how and where you administer Active Directory:

| Edition | Executable / Source / Build Script | Best For | Remote Auth & EDR Profile |
| :--- | :--- | :--- | :--- |
| **Domain-Joined Zero-EDR Edition** | `AccountLockoutHelper.exe`<br>`Program-Code.cs` + `app.manifest` + `Build-Executable.cmd` | **Domain-joined PCs & servers** (recommended default) | Strictly **Integrated Windows Authentication** only—zero multi-domain profiles, zero `Switch Domain / Auth` or `DomainCredentialsDialog`, zero `SecureString`, zero saved domain/username, zero P/Invoke (`DllImport`), zero DPAPI/PBKDF2 crypto, zero `System.Security.dll`, and zero `csc.exe` self-updater. |
| **Multi-Domain & Credential-Vault Edition** | `AccountLockoutHelper-MultiDomain.exe`<br>`Program-Code-MultiDomain.cs` + `app.manifest` + `Build-MultiDomain.cmd` | **Non-domain-joined laptops, jump boxes, MSPs & multi-forest admins** | Saves encrypted per-domain profiles (`ProtectedData` + optional 100k PBKDF2 Master Passphrase) using atomic temp-file writes, enforces a sequential-first-DC 1-strike credential guard, and uses `mpr.dll` (`WNetAddConnection2W`/`WNetCancelConnection2W`) for authenticated `IPC$` connections. (`CreateProcessWithLogonW` was removed.) *Note: strict EDR sensors may flag Win32 network/vault APIs.* |

---

## Key Capabilities

- **Domain Lockout & Password Policy Discovery:**
  - Auto-discovers and displays Domain Lockout Threshold (attempts), Lockout Duration (minutes or manual unlock required), Reset Window (minutes), Maximum Password Age (days), and Minimum Password Length directly in the UI and report.

- **Deep User Account Security Attributes & Timestamps:**
  - Evaluates user security attributes via native LDAP:
    - **Password Last Set:** Displays exact timestamp and calculates relative elapsed time (e.g. `14.2 hours ago - RECENT CHANGE`).
    - **Password Expiration:** Identifies whether the account is subject to domain password aging or has `Password Never Expires` enabled.
    - **Last Bad Password Attempt:** Displays timestamp and the current `badPwdCount` tally.
    - **Last Successful Domain Logon:** Extracts `lastLogonTimestamp`.
    - **Account Expiration:** Reports account expiration date or `Never`.
    - **Primary Security Groups:** Lists user's top group memberships (`memberOf`).

- **Smoking-Gun Diagnosis Engine:**
  - Correlates the user's `pwdLastSet` timestamp against security log lockout events.
  - When a user updated their password within the last 72 hours and lockouts occurred *after* that timestamp, the tool flags `[CONFIRMED STALE CREDENTIALS]` and isolates the offending caller machines or wireless profiles that are authenticating with the old password.

- **Unlock Accountability & Tracking (Event ID 4767 vs. Automatic FGPP Expiration):**
  - Scans Domain Controller Security logs for Event ID 4767 (*"A user account was unlocked"*).
  - Identifies exactly who performed manual account unlocks (`SubjectUserName` and `SubjectDomainName`), the Domain Controller that processed it, and the exact timestamp.
  - **Fine-Grained Password Policy (FGPP / PSO) Detection:** Active Directory does not record an event when an account is automatically unlocked by a duration timer. The tool queries `msDS-ResultantPSO`, checks for the absence of Event 4767, and explicitly identifies when an account was auto-unlocked by policy timer (e.g. `Unlock Resolution: AUTOMATIC UNLOCK via FGPP '<PSO-Name>'`).
  - **Post-Unlock Logon Verification:** Correlates the user's latest lockout event with subsequent successful logons (`lastLogonTimestamp` and Event 4624) to confirm whether the user has successfully authenticated since their last lockout.

- **Targeted Forensic Deep Dive (Events 4625, 4771, 4624, 4740, 4776, 4767, 4724):**
  - **Overcoming Masked Caller Devices:** During NTLM, RDP, or proxy authentications, Event 4740 often records the Domain Controller itself as the caller. When a user is selected, the tool automatically queries Event 4625 (Logon Failure), Event 4771 (Kerberos Pre-Auth Failure), Event 4776 (NTLM Validation), and Event 4624 (Logon Success) scoped specifically to that account.
  - **Caller Computers & Client IPs UI:** **Edition 1 (`Program-Code.cs`)** displays hostnames and client IPs together in one unified **Caller Computers & Client IPs** list box; **Edition 2 (`Program-Code-MultiDomain.cs`)** keeps them in separate **Caller Computers** and **Notable Client IPs** boxes. Both use the same hostname/IP collection, reverse DNS, and deduplication logic.
  - **Asynchronous Reverse DNS (PTR) Resolution:** Automatically resolves client IP addresses to hostnames in the background and renders inline mappings (e.g., `10.1.20.45 -> WKSTN-042.corp.contoso.com`), automatically refreshing the selected IP's detail/session query once resolved.
  - **Intelligent Machine Deduplication:** Automatically filters out IP addresses whose resolved hostnames match workstations already listed in Caller Computers, merging their IPs inline (`WORKSTATION (10.x.x.x)`) and combining event counts.
  - **Targeted Active Directory Computer Object Inspection:** Directly inspects single AD computer objects (`(&(objectCategory=computer)(sAMAccountName=SHORTNAME$))`) to report Operating System, version, OU location, and classification (Windows Server vs. Windows Workstation vs. Non-domain Linux, Chromebook, or mobile device).
  - **EDR & MDR Safe Scoped Execution:** Never conducts massive, domain-wide event queries that can trigger Managed Detection and Response (MDR/EDR) alarms (such as Arctic Wolf, SentinelOne, CrowdStrike, or Microsoft Defender). Queries are targeted strictly to the investigated user and bounded to the selected lookback window (default 7 days; configurable `24 Hours` / `7 Days` / `30 Days` / `90 Days`, with Event `4624` capped at 24 hours).

- **Enterprise 802.1X Wi-Fi & NPS / RADIUS Proxy Playbook:**
  - Detects when caller devices point to an authentication proxy (such as Microsoft Network Policy Server / NPS).
  - Outlines the step-by-step procedure to inspect NPS Event ID 6273 on the NPS server to retrieve the physical device's hardware MAC address (`Calling-Station-Id`) and Wi-Fi Access Point location (`Client-Friendly-Name`).

- **Caller Host Connectivity & DNS Resolution:**
  - Runs a fast ICMP Ping test (1000ms timeout) reporting online status and roundtrip latency.
  - Resolves host DNS IPv4/IPv6 addresses and verifies network reachability without triggering EDR computer object discovery alerts.

- **Multi-Domain Profiles, Protected Credential Storage & Non-Domain Remote Execution (Multi-Domain Edition):**
  - *Available in `AccountLockoutHelper-MultiDomain.exe`:* Enables administrators on **non-domain-joined laptops** or across multiple Active Directory forests to save and switch named domain profiles via **"Switch Domain / Auth"** (`+ New`, `Rename`, `Delete`).
  - **Non-Domain Remote Session Auth:** Establishes authenticated `IPC$` connections via `WNetAddConnection2W`/`WNetCancelConnection2W` (`mpr.dll`) before Event Log queries (`CreateProcessWithLogonW` was removed to reduce EDR static detections).
  - **Startup Network Domain Routing:** Automatically detects the current domain via NIC DNS suffixes, `IPGlobalProperties`, and `DomainController.FindOne`, loading matching saved credentials or prompting to save a profile (`DomainSetupPromptDialog`).
  - **Encryption Without & With Master Passphrase:** Saved domain passwords are encrypted on disk with Windows `ProtectedData` (`DataProtectionScope.CurrentUser`), and enabling **Master Passphrase** adds a startup launch lock (max 2 attempts) plus a **100,000-iteration PBKDF2 (`Rfc2898DeriveBytes`)** key layer, wiping volatile secrets on exit.
  - **1-Strike Credential Safety Guard:** Any AD authentication rejection (`Logon Failure` / `0x8007052E`) immediately clears the affected profile's saved password before retrying, preventing accidental domain account lockouts. When scanning multiple DCs with saved vault credentials, the first DC is probed sequentially before fanning out to the remaining DCs in parallel.

- **Header Toolbar Workflow, GitHub Octocat & Live Update Badge (v1.3.0):**
  - **Domain-Joined Zero-EDR Edition Toolbar (Left to Right):** `Version / Update Badge (v1.3.0)` -> `GitHub Octocat Icon` -> `Dark Mode` -> `Refresh Forensics (F5)`.
  - **Multi-Domain Edition Toolbar (Left to Right):** `Version / Update Badge (v1.3.0)` -> `GitHub Octocat Icon` -> `Switch Domain / Auth` -> `Master Passphrase (Passphrase: ON/OFF)` -> `Dark Mode` -> `Refresh Forensics (F5)`.
  - **Hardened GitHub Updater:** Performs a deferred lightweight GitHub check after launch (displaying `v1.3.0` in cyan when current or `"Update Available"` in amber when newer), verifies HTTPS GitHub URLs and edition-matching `.exe` assets (`MZ` PE header + SHA-256 checksum via atomic rename swap, or browser fallback when no checksummed release asset is published), opens a scrollable changelog popup, and cleans up stale `.old`/`.update.tmp` artifacts on startup.

- **Performance, Filtering, Scan Window & Concurrency Architecture:**
  - **Account Filter & Configurable Lookback Window:** Includes an instant account/host filter box (`Filter:`) and selectable scan window (`24 Hours`, `7 Days` default, `30 Days`, `90 Days`) directly above the account lists while preserving user selection across account unlocks.
  - **Bounded Parallel Forensics & Batch LDAP Lookups:** Scans multiple Domain Controllers (with a per-DC wall-clock cap) and resolves PTR hostnames via bounded 4-thread parallel workers with per-DC progress reporting, single-pass XML event parsing, prioritized forensic event caps (critical `4740/4625/4771/4767/4724` queried before high-volume `4776/4624`), 25-account chunked historical LDAP queries, and monotonic sequence guards so rapid user/machine clicks never render stale results.
  - **Event-Code-Driven Recommendations:** Decodes Windows Security sub-status and Kerberos failure codes (`0xC000006A`, `0xC0000064`, `0xC000006D`, `0xC000006E`, `0xC000006F`, `0xC0000070`, `0xC0000071`, `0xC0000072`, `0xC0000133`, `0xC000015B`, `0xC0000193`, `0xC0000224`, `0xC0000234`, `0x6`, `0xC`, `0x12`, `0x17`, `0x18`, `0x19`, `0x25`) and tailors remediation guidance to the actual failure code observed.
  - **Managed Resource & Input Hardening:** Applies RFC 4515 LDAP filter escaping, fail-closed XPath literal formatting, LDAP `Secure | Signing | Sealing` with `ReferralChasingOption.None`, TLS 1.2/1.3 for GitHub update checks, live session re-verification before `logoff.exe`, safe `No` defaults on destructive dialogs (Unlock, Password Reset prompt, Logoff, Reboot, Delete Profile, Purge Vault, Update install), validated `quser.exe` / `qwinsta.exe` / `logoff.exe` / `shutdown.exe` arguments, deterministic `IDisposable` disposal across directory/handle/GDI Font objects, and persistent Dark Mode across Registry and `settings.ini`.

- **Enterprise MDR/EDR Safe Engineering & Testing Verification:**
  - **Domain-Joined Zero-EDR Edition (`Program-Code.cs`):** Pure managed `.NET` execution using Integrated Windows Authentication only—zero `Switch Domain / Auth`, zero `DomainCredentialsDialog`, zero `SecureString`, zero saved credentials/profiles, zero `DllImport`/P/Invoke, zero DPAPI/PBKDF2 crypto vaults, zero `System.Security.dll`, and zero on-host `csc.exe` compilation. Only `DarkMode` and `LastGitHubRepo` UI settings are stored.
  - **Multi-Domain Edition (`Program-Code-MultiDomain.cs`):** Retains bounded 4-thread parallel DC scans and read-only XPath/LDAP queries while enabling `WNetAddConnection2W`/`WNetCancelConnection2W` and `ProtectedData`/PBKDF2 credential vaults for saved multi-domain profiles.

- **Strict Active vs. Historical Separation:**
  - **Currently Locked Out:** Evaluates Active Directory Service Interfaces (`IsAccountLocked`) and domain lockout duration policies to display *only* users who are actively locked out right now.
  - **Previously Locked Out (Forensic History):** Displays enabled accounts that experienced recent lockout events (`Event ID 4740`) but were subsequently unlocked or had their lockout duration expire. Accounts with **0 events** are excluded to eliminate clutter and focus exclusively on recent issues.
  - **Disabled Account Exclusion:** Accounts with the Active Directory `ACCOUNTDISABLE` flag (`userAccountControl` bit 2) are filtered out from both lists.

- **Remote Workstation Session Management (QUSER):**
  - Connects to any caller computer and retrieves all active and disconnected user sessions via `quser.exe`.
  - Enables domain administrators to safely log off the offending session or remotely reboot the workstation.

- **One-Click Account Unlock & Password Reset:**
  - Unlocks user accounts directly across the domain's Primary Domain Controller (PDC) emulator.
  - Prompts to immediately reset the user's password if requested, with options to require a password change at next logon.

- **Structured Tabular Layout with Aligned Columns & Visual Divider Lines:**
  - Native Consolas fixed-width monospace typography ensures all Active Directory fields and values align in a crisp two-column grid (`FIELD | VALUE`).
  - The Event Audit Log Timeline is formatted with dedicated columns (`DATE & TIME | EVENT ID & TYPE | CALLER / IP / WORKSTATION | STATUS / RESULT / CODE | DOMAIN CONTROLLER`) with horizontal and vertical scrollbars, preventing unsightly line wrapping and mid-word breaks.
  - Rich color highlighting for quick visual triage: Red for Active Lockouts and Bad Password failures, Green for Unlocks and Logon Successes, Sky Blue for Section Headers, and Gold/Amber for Warnings.

- **Global Dark Mode Theme Toggle:**
  - Includes a global Dark Mode theme toggle designed for server rooms and data centers.

- **Privacy-First Architecture:**
  - Runs locally on the administrator's machine with zero telemetry and zero unauthorized data transmission. The only outbound internet request is the optional GitHub release check (`api.github.com` / `raw.githubusercontent.com` over TLS 1.2/1.3) or opening the repository in your browser.
  - In the Multi-Domain Edition, optional saved credentials are never written in plaintext—they are encrypted locally via Windows DPAPI (`DataProtectionScope.CurrentUser`) with optional 100,000-iteration PBKDF2 Master Passphrase key binding. (The Domain-Joined Zero-EDR Edition saves no credentials at all—only `DarkMode` and `LastGitHubRepo`.)
  - Deterministic operation based strictly on Active Directory Service Interfaces and Windows Security Event Logs.

---

## Zero-Dependency Architecture & Portability

### System Requirements & Permissions
- **Environment:** Windows 11, Windows 10, or Windows Server 2025/2022/2019/2016.
  - Use **`AccountLockoutHelper.exe`** on **domain-joined PCs** running under your domain administrator Windows session (Zero-EDR footprint).
  - Use **`AccountLockoutHelper-MultiDomain.exe`** on **non-domain-joined PCs**, support laptops, or multi-domain jump boxes (connect via **"Switch Domain / Auth"**).
- **Permissions:** Active credentials must possess Active Directory read permissions, Security Event Log read permissions, and Account Operator / Domain Admin rights for account unlocks, password resets, and remote session management.
- **RSAT:** Zero external RSAT installation required; uses native .NET interfaces.

---

### Distribution Files
| File | Description |
| :--- | :--- |
| **`Build-Executable.cmd`** | Compiles `Program-Code.cs` (with `app.manifest`) into `AccountLockoutHelper.exe` (**Domain-Joined Zero-EDR Edition**) using built-in `csc.exe`. |
| **`Program-Code.cs`** | Pure C# source for the Domain-Joined Zero-EDR Edition (Integrated Windows Auth only; no multi-domain or saved credential code). |
| **`app.manifest`** | Application manifest (`asInvoker`, `1.3.0.0`, Windows 10/11 / Server 2016–2025 compatibility). |
| **`Build-MultiDomain.cmd`** | Compiles `Program-Code-MultiDomain.cs` (with `app.manifest`) into `AccountLockoutHelper-MultiDomain.exe` (**Multi-Domain & Credential-Vault Edition**). |
| **`Program-Code-MultiDomain.cs`** | C# source for the Multi-Domain Edition (Saved Profiles, DPAPI/PBKDF2 vaults, `WNetAddConnection2W`). |
| **`.github/workflows/build-release.yml`** | Manual-only GitHub Actions workflow (`workflow_dispatch`) that compiles either or both `.exe` editions with `csc.exe` and uploads them plus `SHA256SUMS.txt` to **Releases**. |

---

## How to Build & Run

### Option A: Compile & Download from GitHub Releases (Manual Action)
No GitHub Actions run automatically on push, pull requests, or a schedule. When you want compiled `.exe` files on GitHub:
1. Open your repository's **Actions** tab on GitHub.
2. Select **Build & Publish Release (Manual)** and click **Run workflow**.
3. Choose the edition (`both`, `standard`, or `multidomain`), leave **Upload to GitHub Releases** checked, and optionally enter a custom tag (blank uses `v<VERSION>`, e.g. `v1.3.0`).
4. When the run finishes, download **`AccountLockoutHelper.exe`**, **`AccountLockoutHelper-MultiDomain.exe`**, and **`SHA256SUMS.txt`** directly from **Releases** (or from the workflow run's **Artifacts**).

### Option B: Compile Locally on Windows

#### Step 1: Run a Build Script to Compile
1. Double-click **`Build-Executable.cmd`** for the **Domain-Joined Zero-EDR Edition** (`AccountLockoutHelper.exe`), OR double-click **`Build-MultiDomain.cmd`** for the **Multi-Domain Edition** (`AccountLockoutHelper-MultiDomain.exe`).
2. Each script locates the built-in Microsoft .NET C# compiler (`csc.exe`) and compiles its matching `.cs` source file in ~2 seconds.
3. Once compilation finishes, the script asks if you want to launch the generated `.exe` immediately!

#### Step 2: Run or Distribute the Compiled `.exe`
1. Double-click **`AccountLockoutHelper.exe`** (or **`AccountLockoutHelper-MultiDomain.exe`**).
2. **Standalone Deployment Note:** Once compiled, **only the single `.exe` file is required**. You can copy just that `.exe` to a network share, USB flash drive, or Windows PC without any `.cs`, `.cmd`, or external DLL files.

#### Manual Compilation (Alternative)
If you prefer to compile manually from Command Prompt or PowerShell:
```cmd
:: Domain-Joined Zero-EDR Edition (no System.Security.dll needed)
%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /platform:anycpu /optimize+ /win32manifest:app.manifest /out:AccountLockoutHelper.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.DirectoryServices.dll /r:System.DirectoryServices.AccountManagement.dll Program-Code.cs

:: Multi-Domain Edition
%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /platform:anycpu /optimize+ /win32manifest:app.manifest /out:AccountLockoutHelper-MultiDomain.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.DirectoryServices.dll /r:System.DirectoryServices.AccountManagement.dll /r:System.Security.dll Program-Code-MultiDomain.cs
```

---

## Active Directory Forensics & Auditing Details

### Why Traditional LDAP Scripts Report False Positives
In Active Directory, when an account exceeds the lockout threshold, AD sets the `lockoutTime` LargeInteger timestamp. When the domain lockout duration (e.g., 30 minutes) passes, **Active Directory does NOT reset `lockoutTime` to 0**. Instead, the timestamp remains until the user successfully authenticates again or an administrator clears it.

A standard LDAP query for `(lockoutTime>=1)` will return hundreds of unlocked users whose lockouts expired days, weeks, or months ago.

**How Domain Lockout Helper Solves This:**
1. Queries Active Directory using ADSI / DirectoryEntry and invokes `InvokeGet("IsAccountLocked")` (or `UserPrincipal.IsAccountLockedOut()`).
2. Compares the `lockoutTime` against domain password policy (`lockoutDuration`).
3. Cross-references Security Log `Event ID 4740` from all domain controllers.
4. If a user is not actively locked and has **0 recent lockout events**, they are excluded from the investigation lists.

### Security Event IDs Monitored
- **Initial discovery scan (bounded 4-thread parallel across discovered DCs, newest-first):**
  - **Event ID `4740`:** Account locked out (captures `TargetUserName`, caller computer, DC, and timestamp).
  - **Event ID `4767`:** Account unlocked (captures who unlocked it, DC, and timestamp).
- **Targeted per-user deep dive (two-pass prioritized, bounded to the selected lookback window):**
  - **Pass 1 (cap 50/DC):** `4740` (Lockout), `4625` (Logon Failure), `4771` (Kerberos Pre-Auth Failure), `4767` (Unlock), and `4724` (Admin Password Reset).
  - **Pass 2 (cap 25/DC):** `4776` (NTLM Credential Validation) and `4624` (Logon Success, capped at 24 hours).

### Permissions Required
- **Domain Administrators** OR
- Delegated account with:
  - Read permissions on Active Directory user and computer objects.
  - Read permissions on Domain Controller `Security` Event Logs (`Event Log Readers` built-in domain group).
  - Reset Password / Lockout permissions on targeted Organizational Units (OUs).
  - RPC / SMB access (`TCP 135`, dynamic RPC ports, and `TCP 445` as needed) for remote `quser`/`qwinsta`/`logoff`, Event Log fallback, and `shutdown.exe /m`.

---

## Common Incident Troubleshooting Guide

### Scenario 1: Confirmed Stale Credentials Following Password Change
**Root Cause:** The user updated their password within the past 1-3 days. A secondary device (smartphone Wi-Fi profile, tablet, secondary laptop, or mapped drive) continues submitting authentication requests with the old password.
**Remediation Steps:**
1. Select the user in **Previously Locked Out** or **Currently Locked Out**.
2. Note the `[CONFIRMED STALE CREDENTIALS]` banner showing when the password was changed.
3. Review caller computer(s) and client IP(s) in the middle column.
4. If a workstation is listed, clear stored credentials in Windows Credential Manager and run `klist purge`.
5. If a mobile device IP or wireless server is listed, have the user tap **Forget Network** in Wi-Fi settings and re-authenticate.
6. Click **Unlock Selected User**.

### Scenario 2: Stale Session on Multi-User Workstation
**Root Cause:** A user session was left active or disconnected on a shared computer. Background tasks continue attempting authentication with expired credentials.
**Remediation Steps:**
1. Under **Caller Computers & Client IPs** (or **Caller Computers** in the Multi-Domain Edition), select the identified workstation.
2. Under **Current Sessions (QUSER)**, select the user's active or disconnected session.
3. Click **Log Off User Session** (or **Reboot PC** if the host is unresponsive).
4. Unlock the account once the session terminates.

### Scenario 3: Enterprise 802.1X Wireless Credential Loop
**Root Cause:** A mobile device or secondary laptop with stale credentials repeatedly attempts Wi-Fi association against RADIUS/NPS.
**Remediation Steps:**
1. Under **Caller Computers & Client IPs**, observe the RADIUS server or client IP.
2. Have the user select **Forget Network** on their mobile device.
3. Unlock the account.
4. Have the user reconnect with their current password.

---

## Disclaimer & Limitation of Liability

**USE ENTIRELY AT YOUR OWN RISK. THIS SOFTWARE IS PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND.**

* **Universal Blanket Disclaimer:** The author(s) and contributor(s) accept **ABSOLUTELY ZERO RESPONSIBILITY OR LIABILITY WHATSOEVER FOR ANY AND ALL ACTIONS, ERRORS, OPERATIONS, OR OUTCOMES THIS PROGRAM COULD POSSIBLY PERFORM, TRIGGER, OR CAUSE**.
* **Covers Any Action Whatsoever:** This applies without limitation to any password reset, account unlock, account lockout, attribute modification, server or host reboot/shutdown, session termination, process logoff, directory query, network scan, data corruption, database downtime, outage, operating system crash, or business interruption against any machine or account. Any examples mentioned are non-exhaustive illustrations only.
* **100% Operator Responsibility:** It is the exclusive responsibility of the operator, administrator, or organization executing this code to review all scripts and source files prior to execution. You assume 100% of all legal, technical, and operational risk.
* **No Maintenance or Support SLA:** This utility is released on a strict "take it or leave it" basis. The author has zero obligation to answer inquiries, patch bugs, or maintain the project.


---

## License & Commercial Use Policy

This project is licensed under the **Apache License, Version 2.0**.
* **Free & Open Source:** Free to download, inspect, fork, and modify. Keep it open source!
* **Paid & Commercial Software Policy (GitHub Shout-Out):** If you use any part of this code in a paid or commercial software product, all you have to do is drop a quick mention / shout-out on the project's **GitHub repository** (via GitHub Discussions or an Issue) letting us know what product is using it. **You do NOT need to wait for permission or a response**—it is completely open source, so you can proceed immediately.
* **Zero Liability & Warranty Disclaimer:** Subject to the strict disclaimers set forth in [DISCLAIMER.md](DISCLAIMER.md), [NOTICE](NOTICE), and Sections 7 & 8 of the Apache License 2.0. Use 100% at your own risk.

