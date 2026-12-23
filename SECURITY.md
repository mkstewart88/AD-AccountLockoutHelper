# Security Policy

## Maintenance & Support Policy

This software is provided on a strict **"as-is"** and **"take-it-or-leave-it"** basis. There is **no SLA, no guaranteed support, and no obligation to provide updates, bug fixes, or security patches**. 

Issues and pull requests submitted on GitHub may be reviewed, addressed, or completely ignored at the author's sole and absolute discretion. Use and deployment are entirely at the operator's own risk.

---

## Architecture & Security Model

Domain Lockout Helper is engineered for high-security environments, including healthcare (HIPAA), education (FERPA/CIPA), financial institutions, and enterprise networks.

### 1. 100% Offline & Domain-Local Processing
- All authentication logs, Kerberos preauth failures (4771), NTLM logon failures (4625), lockout events (4740), and unlock events (4767) are queried directly from the local domain's Primary Domain Controller (PDC) emulator.
- No telemetry, analytics, crash logs, or diagnostic records are ever sent across the public internet.

### 2. Least-Privilege & Non-Destructive Operations
- Event querying and Active Directory analysis perform standard LDAP and Event Log read operations.
- The only write operations performed are explicit administrator actions:
  - **Unlock User:** Clears the user's `lockoutTime` attribute on the domain controller.
  - **Reset Password:** Updates the user's password using the standard Windows API (`SetPassword`) when explicitly confirmed by the administrator.

### 3. Enterprise EDR Compatibility & Two-Edition Architecture (v1.3.0)
- **Domain-Joined Zero-EDR Edition (`Program-Code.cs` / `AccountLockoutHelper.exe`):**
  - Specifically engineered to operate on strict EDR/XDR-monitored endpoints (SentinelOne, CrowdStrike Falcon, Carbon Black, Microsoft Defender for Endpoint) with **zero P/Invoke (`DllImport`)**, **zero DPAPI/PBKDF2/AES/SHA256 cryptography**, **zero `SecureString` or explicit credential handling**, **zero `NetworkInterface`/`IPGlobalProperties` probes**, **zero raw socket port scans**, and **zero `System.Security.dll` dependency**. All directory and event operations authenticate strictly via Integrated Windows Authentication.
- **Multi-Domain & Credential-Vault Edition (`Program-Code-MultiDomain.cs` / `AccountLockoutHelper-MultiDomain.exe`):**
  - Designed for non-domain-joined workstations and multi-forest administration where explicit credentials are required. Uses `ProtectedData` (`DataProtectionScope.CurrentUser`), optional 100,000-iteration PBKDF2 (`Rfc2898DeriveBytes`) Master Passphrase protection, `CreateProcessWithLogonW`, and `WNetAddConnection2W` (`IPC$`), plus a 1-strike credential circuit breaker to prevent domain account lockouts. Because these Win32 credential and network authentication APIs can trigger strict behavioral EDR alerts, use the Domain-Joined Zero-EDR Edition on monitored domain machines.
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
