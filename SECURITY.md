# Security Policy

## Maintenance & Support Policy

This software is provided on a strict **"as-is"** and **"take-it-or-leave-it"** basis. There is **no SLA, no guaranteed support, and no obligation to provide updates, bug fixes, or security patches**. 

Issues and pull requests submitted on GitHub may be reviewed, addressed, or completely ignored at the author's sole and absolute discretion. Use and deployment are entirely at the operator's own risk.

---

## Architecture & Security Model

Domain Lockout Helper is engineered for high-security environments, including healthcare (HIPAA), education (FERPA/CIPA), financial institutions, and enterprise networks.

### 1. Domain-Local Processing & Zero Telemetry
- Initial lockout/unlock discovery (`4740`, `4767`) and targeted per-user forensic queries (`4740`, `4625`, `4771`, `4767`, `4724`, `4776`, `4624`) run directly against your domain's discovered Domain Controllers (PDC emulator first for authoritative AD state and writes).
- No telemetry, analytics, crash logs, or diagnostic records are ever sent across the public internet. The only outbound HTTPS requests are optional GitHub release checks (`api.github.com` / `raw.githubusercontent.com` over TLS 1.2/1.3).

### 2. Least-Privilege & Non-Destructive Operations
- Event querying and Active Directory analysis perform standard LDAP and Event Log read operations.
- The only write operations performed are explicit administrator actions:
  - **Unlock User:** Clears the user's `lockoutTime` attribute on the domain controller.
  - **Reset Password:** Updates the user's password using the standard Windows API (`SetPassword`) when explicitly confirmed by the administrator.

### 3. Enterprise EDR Compatibility & Two-Edition Architecture (v1.3.0)
- **Domain-Joined Zero-EDR Edition (`Program-Code.cs` / `app.manifest` / `AccountLockoutHelper.exe`):**
  - Specifically engineered to operate on strict EDR/XDR-monitored domain-joined endpoints (SentinelOne, CrowdStrike Falcon, Carbon Black, Microsoft Defender for Endpoint) using **Integrated Windows Authentication only** — zero multi-domain profiles, zero `Switch Domain / Auth` or `DomainCredentialsDialog`, zero `SecureString`, zero saved domain/username settings, **zero P/Invoke (`DllImport`)**, **zero DPAPI/PBKDF2 credential vaults**, **zero `System.Security.dll` dependency**, and **zero on-host `csc.exe` self-compilation**. Only `DarkMode` and `LastGitHubRepo` UI preferences are stored. Enforces LDAP `Secure | Signing | Sealing`, `ReferralChasingOption.None`, RFC 4515 LDAP escaping, fail-closed XPath formatting, SHA-256 verified release updates, live session re-verification before `logoff.exe`, and an `asInvoker` manifest.
- **Multi-Domain & Credential-Vault Edition (`Program-Code-MultiDomain.cs` / `app.manifest` / `AccountLockoutHelper-MultiDomain.exe`):**
  - Designed for non-domain-joined workstations and multi-forest administration where saved encrypted profiles are required. Uses `ProtectedData` (`DataProtectionScope.CurrentUser`), optional 100,000-iteration PBKDF2 (`Rfc2898DeriveBytes`) Master Passphrase protection (enforced on vault saves whenever enabled), atomic temp-file + `File.Replace` writes, `mpr.dll` `WNetAddConnection2W`/`WNetCancelConnection2W` (`IPC$`), and a sequential-first-DC 1-strike credential circuit breaker to prevent domain account lockouts. (`CreateProcessWithLogonW` was removed.) Both editions enforce TLS 1.2/1.3 for GitHub update checks and default destructive confirmations (unlock, logoff, reboot, delete profile, purge vault, update install) to `No`. Because these Win32 network, credential vault, and optional source-updater APIs can still trigger strict behavioral EDR alerts, use the Domain-Joined Zero-EDR Edition on monitored endpoints.
- In both editions, broad directory sweeps (e.g., enumerating all domain computer objects) are intentionally omitted in favor of targeted single-object AD lookups, bounded 4-thread parallel DC scans, and scoped read-only XPath event filters.

---

## Reporting a Vulnerability

If you discover a security vulnerability or security-related issue in this project:

1. **Do not disclose the issue publicly** in GitHub issues or discussions.
2. Please contact the project maintainers directly with a detailed summary, including:
   - Steps to reproduce or proof-of-concept
   - Impact assessment
   - Target environment details (Windows Server version, forest/domain functional level)
3. You will receive an acknowledgment within 48 hours, followed by a mitigation plan and coordinated disclosure timeline.
