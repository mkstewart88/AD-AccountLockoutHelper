# Changelog

All notable changes to **Domain Lockout Helper & Root Cause Investigator** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.3.0] - 2026-12-23

### Split Architecture: Two Purpose-Built Editions
- **Edition 1 — Domain-Joined Zero-EDR Edition (`Program-Code.cs` -> `Build-Executable.cmd` -> `AccountLockoutHelper.exe`):**
  - Strictly for **domain-joined** Windows workstations and servers using **Integrated Windows Authentication** only — zero multi-domain profiles, zero saved domain/username settings, zero `Switch Domain / Auth` button or `DomainCredentialsDialog`, zero `SecureString`, and zero `runas /netonly` workflows.
  - Strictly **zero P/Invoke (`DllImport`), zero DPAPI (`ProtectedData`), zero PBKDF2 (`Rfc2898DeriveBytes`), zero `System.Security.dll`, and zero on-host `csc.exe` self-compilation** to minimize SentinelOne / MDR / EDR alerts.
  - Embeds `app.manifest` (`asInvoker`, version `1.3.0.0`, Windows 10/11 / Server 2016–2025 compatibility) via `/win32manifest:"%~dp0app.manifest"`.
  - Streamlined 4-button header toolbar: `[v1.3.0 / Update Available]` -> `[GitHub Octocat]` -> `[Dark Mode]` -> `[Refresh Forensics (F5)]`.
  - Persists only UI preferences (`DarkMode` and `LastGitHubRepo`) in `HKCU\Software\AccountLockoutHelper` (with `settings.ini` fallback).
  - Includes full v1.2.4/v1.3.0 upgrades: 7-day default lookback window (`24h` / `7d` / `30d` / `90d`), bounded 4-thread parallel DC scans, `ReadEvent` timeouts, account search filter, persisted Dark Mode, LDAP `Secure | Signing | Sealing` with `ReferralChasingOption.None`, 25-account batched historical LDAP queries, single-pass XML event parsing, bounded-timeout DNS/PTR cache with DC IP pre-mapping, column-aware `quser`/`qwinsta` parsing, read-only TerminalServices LSM Event Log fallback, live session re-verification before logoff, safe `No` confirmation defaults, double-reset guard in `ResetPasswordForAccount`, `DomainPolicyInfo`, `badpasswordtime`, `SafeBeginInvoke`, fail-closed `FormatXPathLiteral`, and stale update file cleanup.
- **Edition 2 — Multi-Domain & Credential-Vault Edition (`Program-Code-MultiDomain.cs` -> `Build-MultiDomain.cmd` -> `AccountLockoutHelper-MultiDomain.exe`):**
  - Built for **non-domain-joined workstations, support laptops, jump boxes, and multi-domain/multi-forest administrators** who need saved encrypted domain profiles.
  - Uses Windows `ProtectedData` credential vaults, optional 100,000-iteration PBKDF2 `Master Passphrase` lock, startup network domain auto-detection, the 1-Strike Credential Safety Guard, and `mpr.dll` (`WNetAddConnection2W` / `WNetCancelConnection2W`) for authenticated `IPC$` connections. (`CreateProcessWithLogonW` and pipe P/Invokes were removed to reduce EDR static detection.)
  - *Tradeoff Note:* Because this edition uses `mpr.dll` network-share P/Invoke plus `ProtectedData`/PBKDF2 credential vaults, strict enterprise EDR sensors may flag it. Use Edition 1 on monitored endpoints.

### Changed (Both Editions)
- **7-Day Default Lookback Window:** Default Security Log scan lookback window (`_scanWindowDays`) is `7 Days` (`24 Hours`, `7 Days`, `30 Days`, `90 Days`) for faster multi-DC log collection out of the box.
- **Edition-Aware GitHub Updater:** `AccountLockoutHelper.exe` filters out `*MultiDomain*.exe` assets and only auto-installs SHA-256 verified release `.exe` binaries via atomic rename swap (falling back to opening the release page; no on-host `csc.exe` compilation). `AccountLockoutHelper-MultiDomain.exe` tracks `*MultiDomain*.exe` assets.
- **Aligned Version Metadata:** Synchronized `VERSION`, `app.manifest`, `Program-Code.cs`, and `Program-Code-MultiDomain.cs` to `1.3.0`.

### Hardening & Bug Fixes (Both Editions)
- **Build Manifest Alignment:** Added `/win32manifest:"%~dp0app.manifest"` to `Build-MultiDomain.cmd` so both editions embed the same `asInvoker` + Windows 10/11 / Server 2016–2025 manifest.
- **Event Code Decoding & Recommendations:** Expanded `DecodeSubStatus` with `0xC0000064`, `0xC000006D`, `0xC000006E`, `0xC000006F`, `0xC0000070`, `0xC0000133`, `0xC000015B`, `0x6`, `0xC`, `0x19`, and `0x25`; prioritized targeted forensic event queries (`4740, 4625, 4771, 4767, 4724` before high-volume `4776, 4624`); and updated `RenderAccountDetails` (Standard Edition) to generate remediation guidance from actual failure sub-status codes.
- **Unified List, PTR & Session Safety (Standard Edition):** Merged Caller Computers and Notable Client IPs into one unified **Caller Computers & Client IPs** list box (keeping identical hostname/IP discovery, reverse DNS, and deduplication); snapshots prior selection state before mutating `ResolvedHostname` so async PTR completion properly refreshes `[3] CALLER COMPUTERS` and the selected IP's detail/session query only when a real hostname resolves; tightened `0x25` failure-code matching with word boundaries (`\b0x25\b`); used case-insensitive `SamAccountName` comparison; added `UpdateLogoffButtonState()` enforcing all session/host guards on error/timeout/abort paths; cached and disposed `_targetRowFont`; surfaced AD computer lookup errors instead of swallowing them; normalized single-component versions in `CompareVersions`.
- **Vault, Circuit Breaker & Updater Hardening (Multi-Domain Edition):** Implemented atomic temp-file + `Flush(true)` + `File.Replace` writes in `LocalSecretHelper.WriteTextAtomically`; enforced sequential first-DC probing before parallel fan-out when `auth.LoadedFromVault` is true; added a 15-second per-DC wall-clock cap; enforced `MasterVaultMeta.Enabled` inside `SaveProfileCredentialVault`; switched `QueryGitHubLatestRelease` from regexes to `MiniJson.Deserialize`; enabled TLS 1.2 + TLS 1.3; fixed `IsSameWindowsUser` on non-domain hosts; removed dead `DEMO MODE` logoff branch; fixed blank `4776` status defaulting to bad password; switched `csc.exe` updater capture to async stream readers with rollback on swap failure.
- **Safe-Default Confirmation Prompts:** Added `MessageBoxDefaultButton.Button2` (`No`) and owner references across Unlock, post-unlock Password Reset prompt, Logoff, Reboot, Delete Profile, Purge Vault, Startup Gate Reset Saved Credentials, and added explicit confirmation prompts before installing updates.

---

## [1.2.4] - 2026-12-07

### Security Hardening
- **Stronger PBKDF2 Key Derivation (Items 1 & 2):**
  - Increased default Master Passphrase PBKDF2 iteration count (`DEFAULT_KDF_ITERATIONS`) from `10,000` to `100,000` for newly created and changed passphrases while preserving full backward compatibility for existing vaults storing lower `Iterations`/`PassIterations` metadata.
  - Eliminated redundant key derivation calls during Master Passphrase changes and vault re-sealing so passphrases are derived once per operation.
- **Session Memory Hygiene (Item 3):**
  - Added explicit volatile secret clearing in `FormClosing` and `Dispose` so `_customPassword` and `_sessionMasterPassphrase` are scrubbed from memory immediately upon application exit.
- **LDAP Filter & Event Log XPath Injection Prevention (Items 4 & 5):**
  - Added RFC 4515 LDAP filter escaping (`EscapeLdapFilterValue`) for dynamic user/computer filters in `UnlockAccountClick` and `RenderComputerAdDetails`.
  - Added strict XPath value sanitization (`SanitizeXPathValue`) on account query clauses passed into `FetchTargetedForensicEventsList` (`EventLogQuery`).
- **GitHub URL, Repository Slug & Downloaded Payload Validation (Items 6 & 7):**
  - Added `IsValidGitHubRepoSlug` (`owner/repo` format check) and `IsAllowedGitHubUrl` (strict HTTPS allowlist restricted to `github.com`, `api.github.com`, `raw.githubusercontent.com`, and `objects.githubusercontent.com`) in `OpenGitHubClick` and `UpdateDialog`.
  - Added `MZ` PE header verification for downloaded `.exe` update payloads, structural class/entrypoint validation on downloaded `Program-Code_new.cs` source before `csc.exe` compilation, and automatic startup cleanup of superseded `Updates\AccountLockoutHelper_prev.exe` artifacts.
- **Remote Tool Argument Validation (Item 8):**
  - Added `IsValidRemoteTarget` (blocking flag injection `-...` and shell metacharacters) and `IsValidSessionId` (numeric check) guarding all invocations of `quser.exe` (`QueryQUserAsync`) and `shutdown.exe` (`RebootComputerClick`, `LogoffUserClick`).

### Performance & Concurrency
- **Bounded Parallel Multi-DC Log Scans & Parallel PTR Resolution (Items 9 & 10):**
  - Added `RunBoundedParallel` (capped at max 4 concurrent threads) to scan multiple Domain Controllers in parallel during `StartRefreshAsync` and `FetchTargetedForensicEventsList`, delivering up to ~3-4x faster multi-DC log collection while maintaining low-noise enterprise EDR/XDR telemetry.
  - Parallelized reverse DNS PTR lookups across notable client IPs using `ResolvePtrWithTimeout` (1500ms bounded lookup) backed by a thread-safe `_ptrCache`.
- **Single-Pass XML Event Parsing & Batched Historical LDAP Queries (Items 11 & 12):**
  - Parsed `EventRecord.ToXml()` once per record in `GetNamedEventDataFromXml` instead of making repeated per-field XML serialization calls.
  - Replaced N+1 sequential `FindOne()` calls for historical accounts with 25-account chunked LDAP batch queries (`HistoricalAdInfo`) plus automatic fallback for incomplete batches.
- **Stale-Worker Race Guards, Immutable Auth Snapshots & GDI Resource Reuse (Items 13 & 14):**
  - Added `AuthSnapshot` plus monotonic `_scanLoadSeq`, `_accountLoadSeq`, and `_quserLoadSeq` sequence tokens (sharing click generation guards across `RenderComputerAdDetails` and `QueryQUserAsync`) so rapid account/machine clicks never render out-of-order background results or mid-flight credential mutations.
  - Wrapped `DirectoryEntry`, `SearchResultCollection`, and `SecureString` instances in deterministic `using` blocks, cached shared GDI `Font` objects (`_rtbRegularFont`, `_rtbBoldFont`, `_listBoldFont`), and replaced unmanaged `SendMessage` redraw suspension with managed `RichTextBox.SuspendLayout()` / `ResumeLayout()`.

### UX & Smoothness
- **Instant Account Filter, Configurable Scan Window & Persisted Dark Mode (Items 15 & 16):**
  - Added a compact `Filter:` search box (`_txtAccountFilter`, matching name, username, or caller workstation) and `Window:` selector (`24 Hours`, `7 Days`, `30 Days`, `90 Days` defaulting to `7 Days`) in Column 1 with proper Dark Mode `ComboBox` styling.
  - Persisted Dark Mode preference across `HKCU\Software\AccountLockoutHelper` and `settings.ini`, added live per-DC progress updates (`Scanning Security logs: DC (X/Y DCs)...`), preserved user selection when unlocking an account (`PopulateAccountLists(sam)`), and aligned `lblSessionHelp` copy with actual logoff behavior.
- **Reliable `QUSER` Session Enumeration, Fast Forensics & Remote Logoff/Reboot Diagnostics:**
  - Removed the blanket QUSER skip on IPv4 targets in `QueryQUserAsync`, pre-mapped discovered Domain Controller IPs in `_ptrCache` via DNS (`Dns.GetHostAddresses`) so DCs identify cleanly even without PTR reverse lookup zones, and preserved full resolved FQDNs with prioritized multi-target fallback (hostname -> direct `AssociatedIP` / FQDN for Caller Computers; FQDN -> short NetBIOS name / raw IP for Notable IPs, capped at 2 targets with immediate exit upon `Access Denied` to run Event Log recovery right away).
  - Replaced blocking `StandardOutput.ReadToEnd()` in `TryExecuteQUser` with shared non-blocking asynchronous `OutputDataReceived`/`ErrorDataReceived` stream reading (`ExecuteProcessWithCapture`) capped at a 2.5-second timeout per probe, skipped redundant `qwinsta` / custom-credential retries when RPC times out or when saved credentials match the current Windows identity (`IsSameWindowsUser`), and halted fallback probing immediately once a host responds.
  - Added automatic `qwinsta.exe` cross-check/fallback when `quser.exe` reaches the host with zero parsed sessions, `Sysnative` WOW64 path resolution (`ResolveSystemToolPath`), local-machine direct query fallback, broadened session row regex (`\S+` state + trailing `$` target cleanup), and a tightly bounded read-only `EventLogSession` fallback (`TryQuerySessionsFromEventLog` on `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` filtered to current boot, 80-event / 1.5s cap, with automatic `SessionAuthentication.Ntlm` fallback for raw IP/non-domain targets) when `quser`/`qwinsta` return `No User exists` or `Access denied`.
  - Enabled instant cached Caller Computer & Notable IP preview upon clicking an account (preserving any in-progress computer click while background targeted forensics complete), added `ReverseDirection = true` and a scoped 24-hour `4624` / 7-day lockout XPath filter (capped at 35 records / 3s per DC) in `FetchTargetedForensicEventsList`, lowered PTR lookup wait to 700ms, and displayed merged PTR-resolved client IPs inline on Caller Computer rows (e.g. `VS-HPSCL-LP (10.184.10.101)`).
  - Upgraded `LogoffUserClick` and `RebootComputerClick` to capture `stdout`/`stderr` via `ExecuteProcessWithCapture` and surface detailed Windows error messages plus clear `runas /netonly` / `AllowRemoteRPC` guidance instead of bare exit codes.
  - Enabled ListView item hover tooltips (`ShowItemToolTips`) displaying the full per-target attempt trace, surfaced clear `0 active or disconnected sessions` vs RPC/firewall error rows without counting notice rows during reboot checks, and widened Column 1's `Window:` label cell to prevent line wrapping at higher DPI scales.

### MDR/EDR Safety & Verification
- Preserved 100% pure managed `.NET` execution: zero `DllImport`/P/Invoke declarations, zero legacy CryptoAPI CSP classes, zero raw socket port probes, and zero child shells. Bounded concurrency (max 4 workers) and strict scoped read-only XPath/LDAP queries passed static analysis checks and multi-DC runtime validation with zero EDR/XDR behavioral alerts.

---

## [1.2.3] - 2026-11-23

### Changed
- **Header Toolbar Button Ordering:**
  - Reorganized the top-right action toolbar in both the desktop WinForms application and interactive web console into the exact workflow sequence (left to right):
    - `Version / Update Badge (v1.2.3)` -> `GitHub Octocat Icon` -> `Switch Domain / Auth` -> `Master Passphrase (Passphrase: ON)` -> `Dark Mode` -> `Refresh Forensics (F5)`.
- **Revamped Master Passphrase & Application Security Dialog (`MasterPassphraseDialog`):**
  - **Fixed Pre-Filled Passphrase Issue:** Reopening the Master Passphrase dialog no longer pre-populates the current passphrase field; every passphrase prompt opens strictly blank.
  - **Action-Driven Layout (Zero Upfront Textboxes):** Removed all text input fields from the main Master Passphrase dialog landing screen so no input fields appear until an explicit action button is chosen.
  - **Streamlined Controls:** Removed the redundant `'X'` close button in favor of a clear `'Close'` button and explicit modal flows.
  - **Three Focused Action Flows (when Passphrase is ON):**
    - **`Change Passphrase` (`ChangePassphrasePromptDialog`):** Opens a clean, dedicated prompt for Current Master Passphrase, New Master Passphrase, and confirmation.
    - **`Remove Passphrase (Keep Creds)` (`RemovePassphraseConfirmDialog`):** Opens a confirmation dialog explaining that the startup password lock will be removed while keeping all saved domain credentials encrypted under Windows User Protection, asks *"Are you sure?"*, and requires entering the current Master Passphrase.
    - **`Reset App` (`ResetAppConfirmDialog`):** Opens a formal data-erasure notice explaining that proceeding will permanently delete all saved application information, remove the Master Passphrase lock, and erase all saved domain profiles and credentials—accompanied by a capitalized, bold **RED `"ARE YOU SURE?"`** warning prior to **`Yes` / `No`** selection (`DomainProfileManager.ResetAllAppData`).
  - When Master Passphrase is OFF, presents **`Set Master Passphrase`**, **`Reset App`**, and **`Close`**, while clearly explaining that saved domain passwords remain encrypted via Windows User Protection.

### Removed
- **Removed `'Set Primary'` Profile Designation:**
  - Removed the `Set Primary` button, `[Primary]` display tag, `IsPrimary` storage flag, and static primary fallback logic from `DomainProfile`, `DomainCredentialsDialog`, `DomainSetupPromptDialog`, and startup routing (`StartStartupAutoDetectAsync`).
  - **Why this change was made:** Real-world multi-domain validation confirmed that automatic network domain detection accurately identifies the currently plugged-in domain and loads matching saved credentials (or falls back directly to the local computer's joined domain via `LDAP://<joinedDomain>/RootDSE`). Keeping a static Primary profile added unnecessary UI clutter and had no effect when a valid plugged-in domain matched saved profiles.

### Security Architecture & Enterprise MDR/EDR Verification
- **Credential Protection Without vs. With Master Passphrase:**
  - **Without Master Passphrase (Default):** Saved domain passwords are never stored in plaintext. Every credential vault (`profile_creds.dat`) is sealed using standard Windows `ProtectedData.Protect(..., DataProtectionScope.CurrentUser)` (DPAPI bound to the active Windows user profile) combined with a profile-specific SHA-256 scope tag.
  - **With Master Passphrase Enabled:** Enabling the optional Master Passphrase adds both a startup unlock gate (maximum 2 attempts before application exit) and an additional `Rfc2898DeriveBytes` (PBKDF2, 10,000 iterations, 16-byte random salt) derived key layered directly into `ProtectedData` entropy.
- **Why Cryptographic & Network APIs Were Modernized (Zero MDR/EDR False Positives):**
  - Replaced legacy CryptoAPI CSP classes (`RSACryptoServiceProvider`, `AesCryptoServiceProvider`, `CspParameters`, `RNGCryptoServiceProvider`, `HMACSHA256`) and unmanaged P/Invoke (`DllImport`) calls with pure managed `.NET` `ProtectedData`, `Rfc2898DeriveBytes`, and `SHA256`.
  - Replaced raw socket port-probing (`TcpClient`), child DNS lookup processes (`nslookup.exe`), and `HKLM` TCP/IP registry reads with native managed Active Directory DC Locator APIs (`DirectoryContext` + `DomainController.FindOne` / `GetDomainController`), `NetworkInterface.GetAllNetworkInterfaces()`, `IPGlobalProperties`, and managed `Dns.GetHostAddresses` + single ICMP `Ping`.
  - Replaced detached `.cmd` self-update scripts and startup executable deletion patterns with in-app staging under `%LOCALAPPDATA%\AccountLockoutHelper\Updates`.
- **How MDR/EDR Compliance Was Verified in Testing:**
  - Conducted static source audits across `Program-Code.cs` confirming zero banned P/Invoke declarations, zero unmanaged CSP cryptographic engines, zero raw port scanners, and zero anomalous child-shell spawners, alongside full C# 5 / `.NET Framework 4.x` (`csc.exe`) build verification.
  - Executed end-to-end runtime validation across enterprise MDR/EDR-monitored domain-joined workstations and non-domain endpoints covering startup domain detection, profile auto-connection with saved credentials, Master Passphrase enable/change/remove/reset flows, scoped 7-day Event 4740/4771/4625 lookups, and GitHub release checks—confirming clean execution with zero sensor triggers or quarantines.

---

## [1.2.2] - 2026-11-20

### Added
- **Multi-Domain Profiles, Protected Credential Storage & Primary Fallback (`Switch Domain / Auth`):**
  - Added full multi-domain profile management (`+ New`, `Rename`, `Set Primary`, `Delete`) persisted to `%LOCALAPPDATA%\AccountLockoutHelper\Profiles.json`.
  - Added **"Save & protect password for this profile (Windows User Protection)"** credential persistence sealed using native managed `.NET` `ProtectedData` (`DataProtectionScope.CurrentUser`).
- **Global Master Passphrase Lock:**
  - Added a top-right **"Master Passphrase"** / **"Passphrase: ON"** header button and `MasterPassphraseDialog`.
  - When enabled, protects saved profile credentials with `Rfc2898DeriveBytes` (PBKDF2) key derivation bound into Windows `ProtectedData` scope tags, enforces a startup unlock gate (`StartupMasterPassphraseGateDialog`, max 2 attempts), and provides **Change Passphrase**, **Remove (Keep Creds)**, and **Reset All Saved** recovery.
- **Startup Network Domain Detection & Automatic Credential Routing:**
  - Automatically inspects what Active Directory domain the machine is currently plugged into (via live NIC DNS suffixes, `IPGlobalProperties`, native `.NET` `DomainController.FindOne` / `GetDomainController`, and managed DNS + ICMP Ping checks) on launch, including single-label NetBIOS domain profile matching.
  - When the plugged-in domain matches a saved profile with stored credentials, automatically unlocks and connects with those credentials.
  - When the plugged-in domain matches the computer's joined domain (and no custom credentials override it), automatically connects using the local computer's integrated Windows credentials with zero prompts.
  - When auto-detection cannot positively identify a domain, falls back in order: **Primary profile -> local joined Windows credentials -> setup prompt (`DomainSetupPromptDialog`)**.
  - Enforces a **Credential Safety Guard** across pre-flight RootDSE binds, LDAP queries, and DC Event Log sessions: any bad-credential rejection immediately clears the saved password to prevent AD account lockouts.
- **Octocat Vector GitHub Button & Startup Update Status Badge:**
  - Replaced `"GitHub"` text button with a crisp GDI+ vector GitHub Octocat icon button.
  - Updated the header updater button to display installed version (`v1.2.2` in cyan) when current and run a deferred lightweight GitHub check after launch, flipping to amber **"Update Available"** when a newer release is detected.
  - Stages in-app updates under `%LOCALAPPDATA%\AccountLockoutHelper\Updates` and swaps cleanly without spawning auxiliary `.cmd` scripts.
- **Endpoint Security & Static Analysis Hardening:**
  - Replaced custom unmanaged/asymmetric cryptographic engines, machine registry probes, external DNS helper subprocesses, startup executable cleanup, and temporary batch-script updaters with standard managed `.NET` `ProtectedData`, native `DomainController.FindOne`, and non-impersonating assembly metadata.

---

## [1.2.1] - 2026-11-12

### Changed
- **Testing Update Functionality:**
  - Testing update functionality
  - Increased header button group spacing (60–65px gaps) for maximum visual distinction.
  - Disabled 'Update & Restart' button when up to date, enabling exclusively upon newer release detection.
  - Streamlined update log output to maintain clean, action-focused logging without forcing scrollable release notes.

---

## [1.2.0] - 2026-11-06

### Added
- **Top-Right GitHub Repository Quick-Access:**
  - Added a dedicated **"GitHub"** button in the top-right header panel of the compiled executable.
  - One-click access to the official project repository (`mkstewart88/AD-AccountLockoutHelper`) in the operator's default web browser.
- **Header Button Grouping & Distinguishability:**
  - Distinct visual button grouping for enhanced usability and workflow clarity:
    - **Group 1 (Repository & Updates):** `[GitHub]` and `[Update]` grouped together.
    - **Group 2 (Settings & Environment):** `[Dark Mode]` and `[Switch Domain / Auth]` grouped together.
    - **Group 3 (Primary Action):** `[Refresh Forensics (F5)]` remains standalone in bold blue with high-contrast emphasis.
  - Streamlined header layout: Removed verbose subtitle banner to maximize screen space and provide clean vertical alignment.
- **Interactive Changelog & Release Notes Modal (`ChangelogDialog`):**
  - Added an automatic scrollable popup dialog displaying full release notes and changelog whenever an update is detected.
  - Includes a prominent "OK" dismissal button and supports standard window close ("X"), Enter, or Esc keys.
  - Includes a "View Changelog" button in the update dialog for on-demand review of release notes.
- **GitHub In-App Updater & Self-Replacement Engine:**
  - Added a dedicated **"Update"** button in the top-right header panel of the application.
  - Resolved repository endpoint mapping to `mkstewart88/AD-AccountLockoutHelper` with candidate fallback support.
  - Fixed Windows Forms ampersand accelerator mnemonic bug to ensure button text explicitly renders as **"Update & Restart"** (not "Update Restart").
  - Automatically queries GitHub releases and raw repository files over TLS 1.2 to compare the local installed version with the latest release.
  - Dual-mode update delivery: directly downloads precompiled `.exe` binary assets or pulls updated `Program-Code.cs` and compiles it natively using the local Microsoft C# compiler (`csc.exe`) in ~2 seconds.
  - Automatic in-place binary hot-swap and application restart via a detached self-deleting launcher script (`ALH_SelfUpdate_*.cmd`).
  - Remembers target GitHub repository settings in `HKCU\Software\AccountLockoutHelper` with automatic migration from legacy repository identifiers.
- **Non-Domain Joined Computer Support:**
  - Added native support to execute the application from non-domain joined workstations, support laptops, jump boxes, and home lab systems without requiring the host machine to be joined to the target Active Directory domain.
  - Retains 100% backward-compatible default behavior: automatically discovers and queries the local machine's joined domain on startup using integrated Windows authentication.
- **Top-Right Domain & Credential Switcher:**
  - Added a dedicated **"Switch Domain / Auth"** button in the top-right header panel.
  - Provides an interactive modal dialog (`DomainCredentialsDialog`) supporting custom target domain or Domain Controller FQDN, username, and masked password input.
  - Includes a checkbox to quickly revert to the local computer's joined domain and integrated credentials.
  - Automatically resets and restarts the search upon connection, refreshing locked accounts, historical records, caller computers, notable IPs, and event timelines.
- **Secure Domain & Username Persistence:**
  - Persists the last used domain and username across application restarts in `HKCU\Software\AccountLockoutHelper` with fallback to `%LOCALAPPDATA%\AccountLockoutHelper\settings.ini`.
  - Strict zero-persistence credential guarantee: **passwords are held strictly in volatile memory and are never saved to registry or disk under any circumstances**.
- **Real-Time Authentication & Version Tracking:**
  - Added explicit application version display (`v1.2.0`) in the window title bar and status strip.
  - Added an authentication mode indicator (`[Integrated Auth]` vs. `[Auth: DOMAIN\username]`) to the status strip with color-coded status highlights.
- **Graceful Non-Domain Startup Prompt:**
  - When started on a computer that is not joined to a domain or where Domain Controllers cannot be contacted, the tool prompts the operator to specify target domain credentials directly.
- **Full Remediation Tool Compatibility:**
  - Ensured account unlocking, administrative password resets, targeted Active Directory computer inspections, and remote security event log queries seamlessly route through the active credentials.

---

## [1.1.0] - 2026-10-30

### Added
- **Expanded Forensic Event Suite:**
  - Integrated Security Event IDs 4624 (Logon Success), 4625 (Logon Failure), 4771 (Kerberos Pre-Auth Failure), 4740 (Account Lockout), 4776 (NTLM Credential Validation), 4767 (Account Unlocked), and 4724 (Administrator Password Reset).
  - Bounded targeted XPath event readers (recent 7 days, max 50 events per DC) ensuring zero MDR/EDR behavioral alerts.
  - Real-time post-unlock logon verification (Event 4624) resolving Active Directory `lastLogonTimestamp` replication lag, with inline guidance explaining local workstation screen unlock (Logon Type 7) Kerberos TGT caching.
- **Dual-Box Caller Computer & Notable IP Separation:**
  - Dedicated **Caller Computers (Workstations / Servers)** list box strictly for managed Windows hostnames.
  - Dedicated **Notable Client IPs (Event Log Source IPs)** list box for client IP addresses originating from authentication events.
- **Asynchronous Reverse DNS (PTR) Resolution:**
  - Non-blocking reverse DNS lookups on background thread displaying inline hostname mappings (e.g., `10.1.20.45 -> WKSTN-042.corp.contoso.com`).
- **Targeted Active Directory Computer Object Inspection:**
  - Real-time single-object AD lookup (`(&(objectCategory=computer)(sAMAccountName=SHORTNAME$))`) determining OS, version, OU path, and device category (Windows Server vs. Windows Workstation vs. Non-domain Linux/Chromebook/mobile endpoint).
- **Intelligent Machine Deduplication & Event Aggregation:**
  - Automatically deduplicates and merges IPs matching physical caller computers (e.g. `WKSTN-042` appearing once in Caller Computers with combined event counts and Associated Client IPs listed).
  - Prevents redundant IP listings when multiple network adapters (Ethernet and Wi-Fi) or DHCP leases authenticate the same physical machine.
- **Structured Tabular Layout with Aligned Columns & Visual Dividers:**
  - Standardized on Consolas monospace font with horizontal/vertical scrolling to eliminate awkward word-wrap breaks across dates, timestamps, and numbers.
  - Aligned two-column table (`FIELD | CURRENT AD VALUE`) with clean column borders and visual header divider bars.
  - Formatted Event Audit Log Timeline into dedicated columns (`DATE & TIME | EVENT ID & TYPE | CALLER / IP / WORKSTATION | STATUS / RESULT / CODE | DOMAIN CONTROLLER`).
  - Color-highlighted status flags: bold Red for active lockouts and bad password failures, bold Green for unlocks and successful logons, Sky Blue for section banners, and Amber for pre-auth/NTLM notices.
- **Password Reset Enhancements:**
  - Added checkbox to require the user to change their password at next logon (`user.ExpirePasswordNow()`).

### Fixed
- Fixed C# compiler variable scope error (`CS0103: infrastructureNote`) in `RenderComputerAdDetails`.
- Fixed Column 2 TableLayoutPanel layout overlap where action buttons collided with the Target Details rich text box at cell (0, 2).
- Fixed ListBox string caching so reverse DNS resolved hostnames immediately render upon background thread completion.
- Removed unused private GroupBox fields (`_grpAccounts`, `_grpComputers`, `_grpSessions`) eliminating compiler warnings.

---

## [1.0.5] - 2026-10-29

### Added
- **Version Numbering in Releases:**
  - Standardized semantic versioning tracking across releases and documentation.
- **Enhanced Tabular Account & Computer Forensics:**
  - Structured Active Directory attributes and computer records into aligned two-column tables (`FIELD | VALUE`) with monospace typography and visual header divider bars.
  - Formatted the Event Audit Log Timeline into dedicated columns with color-highlighted status flags.
  - Standardized Notable Client IPs and Caller Computers to uniformly display `IP -> Hostname (or (cannot resolve)) | N event(s) | Latest: YYYY-MM-DD HH:MM:SS`.
  - Enabled QUSER remote session queries and AD computer inspection for Notable Client IPs.

---

## [1.0.0] - 2026-10-26

### Added
- **Core Lockout Investigation Engine:**
  - Automated detection of Active Directory Primary Domain Controller (PDC) emulator.
  - Real-time querying of Windows Security Event IDs 4740 (Account Lockout), 4771 (Kerberos Pre-Authentication Failed / Bad Password), and 4625 (NTLM Logon Failure).
  - Accurate distinction between **Currently Locked** accounts (via ADSI `IsAccountLocked`) and **Historical Lockout Records** (retaining forensic history while eliminating expired records).
  - Exclusion of disabled accounts (`userAccountControl` bit 2) to eliminate clutter.
- **Root-Cause Analysis:**
  - Automated correlation of user `pwdLastSet` timestamps with lockout events to detect stale credentials following recent password updates.
  - Root cause categorizations for Credential Manager, 802.1X Wireless/RADIUS, Service Accounts/Scheduled Tasks, Stale Mobile ActiveSync profiles, and Shared PC Sessions.
- **Caller Host Diagnostics:**
  - Caller hostname and IPv4/IPv6 resolution via standard DNS.
  - ICMP ping connectivity test (1000ms timeout) reporting latency and reachability.
  - Remote user session enumeration via `quser.exe` with remote logoff and workstation reboot capabilities.
- **Administrative Actions:**
  - One-click domain-wide account unlock clearing the `lockoutTime` attribute.
  - Password reset prompt supporting forced password change at next logon.
- **Portability & Deployment:**
  - Automated batch build script (`Build-Executable.cmd`) to compile `Program-Code.cs` into `AccountLockoutHelper.exe` using the built-in Windows .NET C# compiler (`csc.exe`).
- **Account Unlock Accountability (Event ID 4767):**
  - Scans Domain Controller Security logs for Event ID 4767 ("A user account was unlocked").
  - Identifies who performed prior unlocks (`SubjectUserName`), the reporting Domain Controller, and the exact timestamp.
  - Interleaves unlock events with Event 4740 lockout events in the unified chronological timeline.
- **Enterprise 802.1X Wi-Fi & NPS / RADIUS Playbook:**
  - Automated diagnosis for lockouts originating from Network Policy Server (NPS) or RADIUS proxies.
  - Step-by-step guidance for analyzing NPS Event ID 6273 to extract client hardware MAC addresses (`Calling-Station-Id`) and Access Point locations (`Client-Friendly-Name`).
- **Streamlined Single-Build Architecture:**
  - Standardized on a single, one-click build script (`Build-Executable.cmd`) with flat syntax, no subshell parsing hazards, and automatic compiler discovery.
  - Dedicated standalone C# source code (`Program-Code.cs`) compiling directly to native executable (`AccountLockoutHelper.exe`).

### Security & Hardening
- Complete removal of broad directory sweeps (`objectCategory=computer` LDAP queries) to ensure 100% compliance with enterprise EDR solutions (SentinelOne, CrowdStrike, Defender).
- Event Log queries utilize native, targeted read-only XPath event readers without generating anomalous process telemetry or network scan alerts.
- Full .NET assembly versioning and manifest attributes embedded in C# source.
- 100% offline, deterministic, and privacy-first execution. No telemetry or external data transmission ensuring suitability for secure environments.
