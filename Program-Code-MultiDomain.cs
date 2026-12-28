// =============================================================================
// DOMAIN LOCKOUT HELPER & ROOT CAUSE INVESTIGATOR
// Standalone Native Windows Application (.NET Framework 4.0 / 4.5+ Compatible)
// Copyright (c) 2026 The Domain Lockout Helper Project Contributors. Licensed under the Apache License, Version 2.0.
// See NOTICE for commercial use acknowledgement terms.
//
// DISCLAIMER: USE ENTIRELY AT YOUR OWN RISK. PROVIDED "AS IS" WITHOUT WARRANTY.
// The author assumes zero liability and zero responsibility for any action,
// operation, error, or outcome this program could perform or cause.
// The operator assumes all risk. It is the sole responsibility of the operator to review all code.

//
// COMPILER TARGET & COMPATIBILITY SPECIFICATION:
// -----------------------------------------------------------------------------
// - Compiler: Microsoft (R) Visual C# Compiler (csc.exe) shipped natively in:
//   %SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
// - Language Level: C# 5 (ISO/IEC 23270:2006 / ECMA-334)
// - Framework Target: .NET Framework 4.0, 4.5, 4.6, 4.7, 4.8, 4.8.1
// - Supported OS: Windows 11, Windows 10, Windows Server 2025/2022/2019/2016
// - Runtime Footprint: Zero external dependencies, zero NuGet packages, no runtime install.
//
// MAINTENANCE & CODING RULES FOR FUTURE DEVELOPERS:
// -----------------------------------------------------------------------------
// 1. DO NOT USE C# 6+ FEATURES:
//    - DO NOT use string interpolation ($"hello {name}"). Use string.Format("hello {0}", name).
//    - DO NOT use null-conditional operator (obj?.Prop). Use if (obj != null) check.
//    - DO NOT use nameof() operator. Use explicit string literals.
//    - DO NOT use auto-property initializers (public int X { get; set; } = 0).
//      Initialize properties inside constructors.
//    - DO NOT use expression-bodied method/property syntax (int Foo => 10;).
// 2. ENCODING & PARSER INTEGRITY:
//    - Keep this source file strictly in 7-bit ASCII or UTF-8 without BOM.
//    - Do not embed unicode glyphs/emojis in strings; use clean bracketed tags
//      (e.g., [WI-FI / RADIUS], [SHARED PC SESSION], [CREDENTIAL MANAGER]).
// 3. COMPILATION COMMAND:
//    csc.exe /target:winexe /platform:anycpu /optimize+ /out:AccountLockoutHelper.exe
//    Program-Code.cs /reference:System.dll,System.Core.dll,System.DirectoryServices.dll,
//    System.DirectoryServices.AccountManagement.dll,System.Windows.Forms.dll,System.Drawing.dll,System.Security.dll
// =============================================================================

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using System.DirectoryServices.ActiveDirectory;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Account Lockout Helper - Multi-Domain Edition")]
[assembly: AssemblyDescription("Active Directory Account Lockout Diagnostic Tool (Multi-Domain & Non-Domain Edition)")]
[assembly: AssemblyConfiguration("")]
[assembly: AssemblyCompany("Account Lockout Helper Contributors")]
[assembly: AssemblyProduct("Account Lockout Helper (Multi-Domain Edition)")]
[assembly: AssemblyCopyright("Copyright (C) 2026")]
[assembly: AssemblyTrademark("")]
[assembly: AssemblyCulture("")]
[assembly: AssemblyVersion("1.3.0.0")]
[assembly: AssemblyFileVersion("1.3.0.0")]

namespace DomainLockoutHelper
{
    public class Program
    {
        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }


    public class UserRecord
    {
        public string SamAccountName { get; set; }
        public string DisplayName { get; set; }
        public string UserPrincipalName { get; set; }
        public string EmailAddress { get; set; }
        public string Department { get; set; }
        public string Title { get; set; }
        public bool Enabled { get; set; }
        public bool IsCurrentlyLocked { get; set; }
        public int BadPasswordCount { get; set; }
        public DateTime? LastBadPasswordAttempt { get; set; }
        public DateTime? PasswordLastSet { get; set; }
        public DateTime? LastLogonTimestamp { get; set; }
        public DateTime? AccountExpires { get; set; }
        public bool PasswordNeverExpires { get; set; }
        public bool MustChangePasswordAtNextLogon { get; set; }
        public List<string> MemberOfGroups { get; set; }
        public int EventCount { get; set; }
        public DateTime? LatestEventTime { get; set; }
        public string LatestCaller { get; set; }
        public string LatestDC { get; set; }
        public string ResultantPSO { get; set; }
        public List<LockoutEventItem> Events { get; set; }

        public UserRecord()
        {
            Events = new List<LockoutEventItem>();
            MemberOfGroups = new List<string>();
            Enabled = true;
        }

        public override string ToString()
        {
            string status = IsCurrentlyLocked ? "[LOCKED]" : "[HISTORICAL]";
            string callerInfo = !string.IsNullOrEmpty(LatestCaller) ? "  |  Caller: " + LatestCaller : "";
            return string.Format("{0} {1} ({2})  |  {3} event(s){4}", status, DisplayName ?? SamAccountName, SamAccountName, EventCount, callerInfo);
        }
    }

    public class LockoutEventItem
    {
        public DateTime TimeCreated { get; set; }
        public int EventId { get; set; }
        public string CallerComputer { get; set; }
        public string SourceIp { get; set; }
        public string LogonType { get; set; }
        public string StatusOrCode { get; set; }
        public string UnlockedBy { get; set; }
        public string DomainController { get; set; }
        public long RecordId { get; set; }
    }

    public class CallerComputerItem
    {
        public string ComputerName { get; set; }
        public int EventCount { get; set; }
        public DateTime? LatestEvent { get; set; }
        public string EventTypes { get; set; }
        public string ResolvedHostname { get; set; }
        public List<string> AssociatedIPs { get; set; }

        public CallerComputerItem()
        {
            AssociatedIPs = new List<string>();
        }

        public override string ToString()
        {
            string timeStr = LatestEvent.HasValue ? LatestEvent.Value.ToString("yyyy-MM-dd HH:mm:ss") : "No timestamp";
            bool isIp = System.Text.RegularExpressions.Regex.IsMatch(ComputerName, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");
            if (isIp)
            {
                string hostDisplay = "(resolving...)";
                if (!string.IsNullOrEmpty(ResolvedHostname))
                {
                    if (ResolvedHostname.StartsWith("("))
                    {
                        hostDisplay = "(cannot resolve)";
                    }
                    else
                    {
                        hostDisplay = ResolvedHostname;
                    }
                }
                return string.Format("{0} -> {1}   |   {2} event(s)   |   Latest: {3}", ComputerName, hostDisplay, EventCount, timeStr);
            }
            else
            {
                string ipSuffix = (AssociatedIPs != null && AssociatedIPs.Count > 0)
                    ? string.Format(" ({0})", string.Join(", ", AssociatedIPs.ToArray()))
                    : "";
                return string.Format("{0}{1}   |   {2} event(s)   |   Latest: {3}", ComputerName, ipSuffix, EventCount, timeStr);
            }
        }
    }

    public class QUserSessionItem
    {
        public string UserName { get; set; }
        public string SessionName { get; set; }
        public string SessionId { get; set; }
        public string State { get; set; }
        public string IdleTime { get; set; }
        public string LogonTime { get; set; }
        public string LiveHost { get; set; }
        public string QuerySource { get; set; }
        public bool IsTargetUser { get; set; }
    }

    // -----------------------------------------------------------------
    // ZERO-DEPENDENCY MINIMAL JSON SERIALIZER & PARSER (C# 5 COMPATIBLE)
    // -----------------------------------------------------------------
    public static class MiniJson
    {
        public static object Deserialize(string json)
        {
            if (string.IsNullOrEmpty(json)) return null;
            int index = 0;
            return ParseValue(json, ref index);
        }

        public static string Serialize(object obj)
        {
            StringBuilder sb = new StringBuilder();
            SerializeValue(obj, sb, 0);
            return sb.ToString();
        }

        private static void SkipWhitespace(string s, ref int idx)
        {
            while (idx < s.Length && char.IsWhiteSpace(s[idx])) idx++;
        }

        private static object ParseValue(string s, ref int idx)
        {
            SkipWhitespace(s, ref idx);
            if (idx >= s.Length) return null;

            char c = s[idx];
            if (c == '{') return ParseObject(s, ref idx);
            if (c == '[') return ParseArray(s, ref idx);
            if (c == '"') return ParseString(s, ref idx);
            if (c == 't' && idx + 4 <= s.Length && string.Compare(s, idx, "true", 0, 4, StringComparison.Ordinal) == 0)
            {
                idx += 4;
                return true;
            }
            if (c == 'f' && idx + 5 <= s.Length && string.Compare(s, idx, "false", 0, 5, StringComparison.Ordinal) == 0)
            {
                idx += 5;
                return false;
            }
            if (c == 'n' && idx + 4 <= s.Length && string.Compare(s, idx, "null", 0, 4, StringComparison.Ordinal) == 0)
            {
                idx += 4;
                return null;
            }
            return ParseNumber(s, ref idx);
        }

        private static Dictionary<string, object> ParseObject(string s, ref int idx)
        {
            Dictionary<string, object> dict = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            idx++; // skip '{'
            while (idx < s.Length)
            {
                SkipWhitespace(s, ref idx);
                if (idx >= s.Length) break;
                if (s[idx] == '}') { idx++; return dict; }
                if (s[idx] == ',') { idx++; continue; }
                if (s[idx] != '"') break;
                string key = ParseString(s, ref idx);
                SkipWhitespace(s, ref idx);
                if (idx < s.Length && s[idx] == ':') idx++;
                object val = ParseValue(s, ref idx);
                dict[key] = val;
            }
            return dict;
        }

        private static List<object> ParseArray(string s, ref int idx)
        {
            List<object> list = new List<object>();
            idx++; // skip '['
            while (idx < s.Length)
            {
                SkipWhitespace(s, ref idx);
                if (idx >= s.Length) break;
                if (s[idx] == ']') { idx++; return list; }
                if (s[idx] == ',') { idx++; continue; }
                list.Add(ParseValue(s, ref idx));
            }
            return list;
        }

        private static string ParseString(string s, ref int idx)
        {
            StringBuilder sb = new StringBuilder();
            idx++; // skip opening quote
            while (idx < s.Length)
            {
                char c = s[idx++];
                if (c == '"') return sb.ToString();
                if (c == '\\' && idx < s.Length)
                {
                    char esc = s[idx++];
                    switch (esc)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (idx + 4 <= s.Length)
                            {
                                string hex = s.Substring(idx, 4);
                                int code;
                                if (int.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code))
                                {
                                    sb.Append((char)code);
                                }
                                idx += 4;
                            }
                            break;
                        default: sb.Append(esc); break;
                    }
                }
                else
                {
                    sb.Append(c);
                }
            }
            return sb.ToString();
        }

        private static object ParseNumber(string s, ref int idx)
        {
            int start = idx;
            while (idx < s.Length && (char.IsDigit(s[idx]) || s[idx] == '-' || s[idx] == '+' || s[idx] == '.' || s[idx] == 'e' || s[idx] == 'E'))
            {
                idx++;
            }
            string numStr = s.Substring(start, idx - start);
            long lVal;
            if (long.TryParse(numStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out lVal)) return lVal;
            double dVal;
            if (double.TryParse(numStr, NumberStyles.Float, CultureInfo.InvariantCulture, out dVal)) return dVal;
            return 0L;
        }

        private static void SerializeValue(object value, StringBuilder sb, int indent)
        {
            if (value == null)
            {
                sb.Append("null");
                return;
            }
            string str = value as string;
            if (str != null)
            {
                SerializeString(str, sb);
                return;
            }
            if (value is bool)
            {
                sb.Append(((bool)value) ? "true" : "false");
                return;
            }
            if (value is int || value is long)
            {
                sb.Append(Convert.ToString(value, CultureInfo.InvariantCulture));
                return;
            }
            if (value is double || value is float)
            {
                sb.Append(Convert.ToDouble(value).ToString("R", CultureInfo.InvariantCulture));
                return;
            }
            IDictionary<string, object> dict = value as IDictionary<string, object>;
            if (dict != null)
            {
                sb.Append("{\r\n");
                bool first = true;
                foreach (KeyValuePair<string, object> kv in dict)
                {
                    if (!first) sb.Append(",\r\n");
                    first = false;
                    sb.Append(new string(' ', (indent + 1) * 2));
                    SerializeString(kv.Key, sb);
                    sb.Append(": ");
                    SerializeValue(kv.Value, sb, indent + 1);
                }
                sb.Append("\r\n");
                sb.Append(new string(' ', indent * 2));
                sb.Append("}");
                return;
            }
            System.Collections.IEnumerable list = value as System.Collections.IEnumerable;
            if (list != null)
            {
                sb.Append("[");
                bool first = true;
                foreach (object item in list)
                {
                    if (!first) sb.Append(",");
                    first = false;
                    sb.Append("\r\n");
                    sb.Append(new string(' ', (indent + 1) * 2));
                    SerializeValue(item, sb, indent + 1);
                }
                if (!first)
                {
                    sb.Append("\r\n");
                    sb.Append(new string(' ', indent * 2));
                }
                sb.Append("]");
                return;
            }
            SerializeString(value.ToString(), sb);
        }

        private static void SerializeString(string str, StringBuilder sb)
        {
            sb.Append('"');
            for (int i = 0; i < str.Length; i++)
            {
                char c = str[i];
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < ' ')
                        {
                            sb.Append("\\u");
                            sb.Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
            sb.Append('"');
        }

        public static string GetString(Dictionary<string, object> dict, string key, string defVal)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val) && val != null) return val.ToString();
            return defVal;
        }

        public static bool GetBool(Dictionary<string, object> dict, string key, bool defVal)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val) && val != null)
            {
                if (val is bool) return (bool)val;
                bool b;
                if (bool.TryParse(val.ToString(), out b)) return b;
            }
            return defVal;
        }

        public static int GetInt(Dictionary<string, object> dict, string key, int defVal)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val) && val != null)
            {
                try { return Convert.ToInt32(val, CultureInfo.InvariantCulture); }
                catch { return defVal; }
            }
            return defVal;
        }
    }

    // -----------------------------------------------------------------
    // STANDARD WINDOWS USER DATA PROTECTION (MANAGED DPAPI ProtectedData)
    // -----------------------------------------------------------------
    public static class LocalSecretHelper
    {
        public const int DEFAULT_KDF_ITERATIONS = 100000;

        public static byte[] ComputeSha256Utf8(string text)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return sha.ComputeHash(Encoding.UTF8.GetBytes(text ?? ""));
            }
        }

        public static byte[] ComputeSha256(byte[] input)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return sha.ComputeHash(input ?? new byte[0]);
            }
        }

        public static byte[] DerivePassphraseKey(string passphrase, byte[] salt, int iterations)
        {
            int iters = iterations < 1000 ? DEFAULT_KDF_ITERATIONS : iterations;
            using (Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(passphrase ?? "", salt, iters))
            {
                return kdf.GetBytes(32);
            }
        }

        public static void CreatePassphraseSaltAndKey(string passphrase, int iterations, out byte[] saltOut, out byte[] derivedOut)
        {
            int iters = iterations < 1000 ? DEFAULT_KDF_ITERATIONS : iterations;
            using (Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(passphrase ?? "", 16, iters))
            {
                saltOut = kdf.Salt;
                derivedOut = kdf.GetBytes(32);
            }
        }

        public static void CreatePassphraseSaltAndVerifier(string passphrase, int iterations, out byte[] saltOut, out byte[] verifierOut)
        {
            byte[] derived;
            CreatePassphraseSaltAndKey(passphrase, iterations, out saltOut, out derived);
            verifierOut = ComputeSha256(derived);
            Array.Clear(derived, 0, derived.Length);
        }

        public static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= (a[i] ^ b[i]);
            }
            return diff == 0;
        }

        public static Dictionary<string, object> ProtectUserBytes(byte[] plainBytes, byte[] scopeTag)
        {
            byte[] protectedBytes = ProtectedData.Protect(plainBytes ?? new byte[0], scopeTag, DataProtectionScope.CurrentUser);
            Dictionary<string, object> env = new Dictionary<string, object>();
            env["Format"] = "Windows-ProtectedData-CurrentUser";
            env["DataB64"] = Convert.ToBase64String(protectedBytes);
            return env;
        }

        public static byte[] UnprotectUserBytes(Dictionary<string, object> env, byte[] scopeTag)
        {
            if (env == null) throw new CryptographicException("Missing saved credential envelope.");
            string dataB64 = MiniJson.GetString(env, "DataB64", "");
            if (string.IsNullOrEmpty(dataB64))
            {
                throw new CryptographicException("Credential envelope format upgraded; please re-enter password once.");
            }
            byte[] protectedBytes = Convert.FromBase64String(dataB64);
            return ProtectedData.Unprotect(protectedBytes, scopeTag, DataProtectionScope.CurrentUser);
        }

        public static void WriteTextAtomically(string path, string contents)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            string tempPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                byte[] bytes = Encoding.UTF8.GetBytes(contents ?? "");
                using (FileStream fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush(true);
                }
                if (File.Exists(path))
                {
                    try
                    {
                        File.Replace(tempPath, path, null, true);
                    }
                    catch
                    {
                        string bakPath = path + ".bak";
                        try { if (File.Exists(bakPath)) File.Delete(bakPath); } catch { }
                        File.Move(path, bakPath);
                        try
                        {
                            File.Move(tempPath, path);
                            try { File.Delete(bakPath); } catch { }
                        }
                        catch
                        {
                            try { if (!File.Exists(path) && File.Exists(bakPath)) File.Move(bakPath, path); } catch { }
                            throw;
                        }
                    }
                }
                else
                {
                    File.Move(tempPath, path);
                }
            }
            finally
            {
                DeleteFileSafe(tempPath);
            }
        }

        public static void DeleteFileSafe(string filePath)
        {
            if (string.IsNullOrEmpty(filePath)) return;
            try
            {
                if (File.Exists(filePath)) File.Delete(filePath);
            }
            catch { }
        }
    }

    // -----------------------------------------------------------------
    // MULTI-DOMAIN PROFILES, MASTER VAULT & PRE-FLIGHT REACHABILITY ENGINE
    // -----------------------------------------------------------------
    public class DomainProfile
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public bool IsDefault { get; set; }
        public string TargetDomain { get; set; }
        public string TargetServer { get; set; }
        public string AdminUsername { get; set; }
        public bool UseExplicitCreds { get; set; }
        public string LastUsedUtc { get; set; }

        public DomainProfile()
        {
            Id = "";
            Name = "";
            TargetDomain = "";
            TargetServer = "";
            AdminUsername = "";
            LastUsedUtc = "";
        }

        public override string ToString()
        {
            string dom = !string.IsNullOrEmpty(TargetDomain) ? " (" + TargetDomain + ")" : "";
            return Name + dom;
        }
    }

    public class DomainProfileStore
    {
        public int SchemaVersion { get; set; }
        public string ActiveProfileId { get; set; }
        public List<DomainProfile> Profiles { get; set; }

        public DomainProfileStore()
        {
            SchemaVersion = 2;
            ActiveProfileId = "";
            Profiles = new List<DomainProfile>();
        }
    }

    public class MasterVaultMeta
    {
        public bool Enabled { get; set; }
        public int Iterations { get; set; }
        public string SaltB64 { get; set; }
        public string VerifierB64 { get; set; }

        public MasterVaultMeta()
        {
            Enabled = false;
            Iterations = LocalSecretHelper.DEFAULT_KDF_ITERATIONS;
            SaltB64 = "";
            VerifierB64 = "";
        }
    }

    public class CredentialHealthMeta
    {
        public bool HasSavedCred { get; set; }
        public string Username { get; set; }
        public string TargetDomain { get; set; }
        public string TargetServer { get; set; }
        public bool RequirePassphrase { get; set; }
        public string SavedAtUtc { get; set; }
        public string LastValidatedUtc { get; set; }
        public string LastStatus { get; set; }
        public string LastDetail { get; set; }
        public bool CircuitBreakerTripped { get; set; }
        public string CircuitBreakerReason { get; set; }

        public CredentialHealthMeta()
        {
            Username = "";
            TargetDomain = "";
            TargetServer = "";
            SavedAtUtc = "";
            LastValidatedUtc = "";
            LastStatus = "NONE";
            LastDetail = "No saved password stored for this profile.";
            CircuitBreakerReason = "";
        }
    }

    public class UnwrappedCredentialResult
    {
        public bool Success { get; set; }
        public bool NeedsPassphrase { get; set; }
        public bool Corrupt { get; set; }
        public string Error { get; set; }
        public string TargetDomain { get; set; }
        public string TargetServer { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        public string SavedAtUtc { get; set; }
    }

    public class NetworkProbeResult
    {
        public bool Reachable { get; set; }
        public bool MatchesNicSuffix { get; set; }
        public string Domain { get; set; }
        public string Reason { get; set; }
    }

    public class CredValidationResult
    {
        public bool Healthy { get; set; }
        public bool NeedsPassphrase { get; set; }
        public bool Tripped { get; set; }
        public string Status { get; set; }
        public string Detail { get; set; }
        public string TargetDomain { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
    }

    public class GitHubReleaseCheckResult
    {
        public bool Success { get; set; }
        public bool IsNewer { get; set; }
        public string Repository { get; set; }
        public string LatestVersion { get; set; }
        public string ReleaseName { get; set; }
        public string ChangelogText { get; set; }
        public string ExeDownloadUrl { get; set; }
        public string Error { get; set; }
    }

    public static class DomainProfileManager
    {
        public const AuthenticationTypes ProtectedLdap =
            AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;

        public static string AppDataRoot
        {
            get
            {
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                return Path.Combine(local, "AccountLockoutHelper");
            }
        }

        public static string ProfilesJsonPath
        {
            get { return Path.Combine(AppDataRoot, "Profiles.json"); }
        }

        public static string MirrorProfilesJsonPath
        {
            get
            {
                string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                return Path.Combine(Path.Combine(home, ".account-lockout-helper"), "Profiles.json");
            }
        }

        public static string MasterVaultFilePath
        {
            get { return Path.Combine(AppDataRoot, "passphrase_lock.dat"); }
        }

        public static string GetProfileDir(DomainProfile profile)
        {
            string safeId = (profile != null && !string.IsNullOrEmpty(profile.Id)) ? profile.Id : "default";
            safeId = Regex.Replace(safeId, @"[^a-zA-Z0-9_\-]", "_");
            return Path.Combine(Path.Combine(AppDataRoot, "Profiles"), safeId);
        }

        public static string GetProfileCredFilePath(DomainProfile profile)
        {
            return Path.Combine(GetProfileDir(profile), "profile_creds.dat");
        }

        public static string GetProfileHealthFilePath(DomainProfile profile)
        {
            return Path.Combine(GetProfileDir(profile), "profile_status.json");
        }

        private static byte[] BuildProfileTag(string profileId)
        {
            string normId = string.IsNullOrEmpty(profileId) ? "default" : profileId.Trim().ToLowerInvariant();
            return LocalSecretHelper.ComputeSha256Utf8("ALH-PROFILE-CRED-V1|" + normId);
        }

        private static byte[] BuildGlobalTag()
        {
            return LocalSecretHelper.ComputeSha256Utf8("ALH-MASTER-LOCK-V1");
        }

        public static DomainProfileStore LoadProfiles(string legacySavedDomain, string legacySavedUser)
        {
            DomainProfileStore store = new DomainProfileStore();
            string pathToRead = File.Exists(ProfilesJsonPath)
                ? ProfilesJsonPath
                : (File.Exists(MirrorProfilesJsonPath) ? MirrorProfilesJsonPath : null);

            if (!string.IsNullOrEmpty(pathToRead))
            {
                try
                {
                    string raw = File.ReadAllText(pathToRead, Encoding.UTF8);
                    Dictionary<string, object> root = MiniJson.Deserialize(raw) as Dictionary<string, object>;
                    if (root != null)
                    {
                        store.SchemaVersion = MiniJson.GetInt(root, "SchemaVersion", 2);
                        store.ActiveProfileId = MiniJson.GetString(root, "ActiveProfileId", "");

                        object profListObj;
                        if (root.TryGetValue("Profiles", out profListObj))
                        {
                            List<object> profList = profListObj as List<object>;
                            if (profList != null)
                            {
                                foreach (object itemObj in profList)
                                {
                                    Dictionary<string, object> pDict = itemObj as Dictionary<string, object>;
                                    if (pDict == null) continue;
                                    DomainProfile dp = new DomainProfile();
                                    dp.Id = MiniJson.GetString(pDict, "Id", Guid.NewGuid().ToString("N").Substring(0, 8));
                                    dp.Name = MiniJson.GetString(pDict, "Name", "Domain Profile");
                                    dp.IsDefault = MiniJson.GetBool(pDict, "IsDefault", false);
                                    dp.TargetDomain = MiniJson.GetString(pDict, "TargetDomain", "");
                                    dp.TargetServer = MiniJson.GetString(pDict, "TargetServer", "");
                                    dp.AdminUsername = MiniJson.GetString(pDict, "AdminUsername", "");
                                    dp.UseExplicitCreds = MiniJson.GetBool(pDict, "UseExplicitCreds", false);
                                    dp.LastUsedUtc = MiniJson.GetString(pDict, "LastUsedUtc", "");
                                    store.Profiles.Add(dp);
                                }
                            }
                        }
                    }
                }
                catch { }
            }

            // Migrate legacy saved domain/username if present
            if (store.Profiles.Count == 0 && (!string.IsNullOrEmpty(legacySavedDomain) || !string.IsNullOrEmpty(legacySavedUser)))
            {
                DomainProfile migrated = new DomainProfile();
                migrated.Id = "default";
                migrated.Name = !string.IsNullOrEmpty(legacySavedDomain) ? legacySavedDomain : "Saved Domain";
                migrated.IsDefault = true;
                migrated.TargetDomain = legacySavedDomain ?? "";
                migrated.TargetServer = legacySavedDomain ?? "";
                migrated.AdminUsername = legacySavedUser ?? "";
                migrated.UseExplicitCreds = !string.IsNullOrEmpty(legacySavedUser);
                migrated.LastUsedUtc = DateTime.UtcNow.ToString("o");
                store.Profiles.Add(migrated);
                store.ActiveProfileId = migrated.Id;
                SaveProfiles(store);
            }

            return store;
        }

        public static void SaveProfiles(DomainProfileStore store)
        {
            if (store == null) return;
            try
            {
                if (!Directory.Exists(AppDataRoot)) Directory.CreateDirectory(AppDataRoot);

                List<object> profArr = new List<object>();
                foreach (DomainProfile dp in store.Profiles)
                {
                    Dictionary<string, object> pDict = new Dictionary<string, object>();
                    pDict["Id"] = dp.Id ?? "";
                    pDict["Name"] = dp.Name ?? "";
                    pDict["IsDefault"] = dp.IsDefault;
                    pDict["TargetDomain"] = dp.TargetDomain ?? "";
                    pDict["TargetServer"] = dp.TargetServer ?? "";
                    pDict["AdminUsername"] = dp.AdminUsername ?? "";
                    pDict["UseExplicitCreds"] = dp.UseExplicitCreds;
                    pDict["LastUsedUtc"] = dp.LastUsedUtc ?? "";
                    profArr.Add(pDict);
                }

                Dictionary<string, object> root = new Dictionary<string, object>();
                root["SchemaVersion"] = store.SchemaVersion;
                root["ActiveProfileId"] = store.ActiveProfileId ?? "";
                root["Profiles"] = profArr;

                string json = MiniJson.Serialize(root);
                LocalSecretHelper.WriteTextAtomically(ProfilesJsonPath, json);
            }
            catch { }
        }

        public static DomainProfile GetActiveProfile(DomainProfileStore store)
        {
            if (store == null || store.Profiles.Count == 0) return null;
            if (!string.IsNullOrEmpty(store.ActiveProfileId))
            {
                foreach (DomainProfile dp in store.Profiles)
                {
                    if (string.Equals(dp.Id, store.ActiveProfileId, StringComparison.OrdinalIgnoreCase))
                        return dp;
                }
            }
            return store.Profiles[0];
        }

        public static DomainProfile CreateProfile(DomainProfileStore store, string name, string domain, string username, bool useExplicit)
        {
            DomainProfile dp = new DomainProfile();
            dp.Id = "prof_" + Guid.NewGuid().ToString("N").Substring(0, 10);
            dp.Name = string.IsNullOrEmpty(name) ? (string.IsNullOrEmpty(domain) ? "New Profile" : domain) : name.Trim();
            dp.IsDefault = (store.Profiles.Count == 0);
            dp.TargetDomain = (domain ?? "").Trim();
            dp.TargetServer = dp.TargetDomain;
            dp.AdminUsername = (username ?? "").Trim();
            dp.UseExplicitCreds = useExplicit;
            dp.LastUsedUtc = DateTime.UtcNow.ToString("o");

            store.Profiles.Add(dp);
            SaveProfiles(store);
            return dp;
        }

        public static void DeleteProfile(DomainProfileStore store, DomainProfile target)
        {
            if (store == null || target == null) return;
            RemoveProfileCredentialVault(target, false, "NONE", "Profile deleted.");
            string pDir = GetProfileDir(target);
            try { if (Directory.Exists(pDir)) Directory.Delete(pDir, true); } catch { }
            store.Profiles.RemoveAll(p => string.Equals(p.Id, target.Id, StringComparison.OrdinalIgnoreCase));
            if (string.Equals(store.ActiveProfileId, target.Id, StringComparison.OrdinalIgnoreCase))
            {
                store.ActiveProfileId = store.Profiles.Count > 0 ? store.Profiles[0].Id : "";
            }
            SaveProfiles(store);
        }

        // -----------------------------------------------------------------
        // MASTER PASSPHRASE VAULT MANAGEMENT
        // -----------------------------------------------------------------
        public static MasterVaultMeta GetMasterVaultMeta()
        {
            MasterVaultMeta meta = new MasterVaultMeta();
            if (!File.Exists(MasterVaultFilePath)) return meta;
            try
            {
                string raw = File.ReadAllText(MasterVaultFilePath, Encoding.UTF8);
                Dictionary<string, object> outer = MiniJson.Deserialize(raw) as Dictionary<string, object>;
                if (outer == null) return meta;

                byte[] plainBytes = LocalSecretHelper.UnprotectUserBytes(outer, BuildGlobalTag());
                try
                {
                    string innerJson = Encoding.UTF8.GetString(plainBytes);
                    Dictionary<string, object> inner = MiniJson.Deserialize(innerJson) as Dictionary<string, object>;
                    if (inner != null)
                    {
                        meta.Enabled = MiniJson.GetBool(inner, "Enabled", false);
                        meta.Iterations = MiniJson.GetInt(inner, "Iterations", LocalSecretHelper.DEFAULT_KDF_ITERATIONS);
                        meta.SaltB64 = MiniJson.GetString(inner, "SaltB64", "");
                        meta.VerifierB64 = MiniJson.GetString(inner, "VerifierB64", "");
                    }
                }
                finally
                {
                    Array.Clear(plainBytes, 0, plainBytes.Length);
                }
            }
            catch { }
            return meta;
        }

        public static bool TestMasterPassphrase(MasterVaultMeta meta, string passphrase)
        {
            if (meta == null || !meta.Enabled) return true;
            if (string.IsNullOrEmpty(passphrase)) return false;
            try
            {
                byte[] salt = Convert.FromBase64String(meta.SaltB64);
                byte[] expected = Convert.FromBase64String(meta.VerifierB64);
                byte[] derived = LocalSecretHelper.DerivePassphraseKey(passphrase, salt, meta.Iterations);
                byte[] actual = LocalSecretHelper.ComputeSha256(derived);
                Array.Clear(derived, 0, derived.Length);
                return LocalSecretHelper.FixedTimeEquals(expected, actual);
            }
            catch
            {
                return false;
            }
        }

        public static int SetMasterPassphrase(DomainProfileStore store, string newPassphrase, string currentPassphrase)
        {
            MasterVaultMeta currentMeta = GetMasterVaultMeta();
            if (currentMeta.Enabled && !TestMasterPassphrase(currentMeta, currentPassphrase))
            {
                throw new CryptographicException("Current Master Passphrase is incorrect.");
            }
            if (string.IsNullOrEmpty(newPassphrase) || newPassphrase.Length < 6)
            {
                throw new ArgumentException("Master Passphrase must be at least 6 characters.");
            }

            Dictionary<DomainProfile, UnwrappedCredentialResult> unwrappedList = new Dictionary<DomainProfile, UnwrappedCredentialResult>();
            if (store != null)
            {
                foreach (DomainProfile dp in store.Profiles)
                {
                    if (File.Exists(GetProfileCredFilePath(dp)))
                    {
                        UnwrappedCredentialResult res = UnprotectProfileCredentialVault(dp, currentPassphrase);
                        if (!res.Success)
                        {
                            throw new CryptographicException("Could not unlock saved credentials for profile '" + dp.Name + "': " + res.Error);
                        }
                        unwrappedList[dp] = res;
                    }
                }
            }

            byte[] salt;
            byte[] verifier;
            LocalSecretHelper.CreatePassphraseSaltAndVerifier(newPassphrase, LocalSecretHelper.DEFAULT_KDF_ITERATIONS, out salt, out verifier);

            Dictionary<string, object> inner = new Dictionary<string, object>();
            inner["Enabled"] = true;
            inner["Iterations"] = LocalSecretHelper.DEFAULT_KDF_ITERATIONS;
            inner["SaltB64"] = Convert.ToBase64String(salt);
            inner["VerifierB64"] = Convert.ToBase64String(verifier);
            Array.Clear(verifier, 0, verifier.Length);

            byte[] innerBytes = Encoding.UTF8.GetBytes(MiniJson.Serialize(inner));
            Dictionary<string, object> outer = LocalSecretHelper.ProtectUserBytes(innerBytes, BuildGlobalTag());
            Array.Clear(innerBytes, 0, innerBytes.Length);
            outer["SchemaVersion"] = 4;

            if (!Directory.Exists(AppDataRoot)) Directory.CreateDirectory(AppDataRoot);
            LocalSecretHelper.WriteTextAtomically(MasterVaultFilePath, MiniJson.Serialize(outer));

            int count = 0;
            foreach (KeyValuePair<DomainProfile, UnwrappedCredentialResult> kv in unwrappedList)
            {
                SaveProfileCredentialVault(kv.Key, kv.Value.TargetDomain, kv.Value.TargetServer, kv.Value.Username, kv.Value.Password, newPassphrase);
                kv.Value.Password = null;
                count++;
            }
            return count;
        }

        public static int RemoveMasterPassphraseKeepCreds(DomainProfileStore store, string currentPassphrase)
        {
            MasterVaultMeta currentMeta = GetMasterVaultMeta();
            if (!currentMeta.Enabled) return 0;
            if (!TestMasterPassphrase(currentMeta, currentPassphrase))
            {
                throw new CryptographicException("Current Master Passphrase is incorrect.");
            }

            Dictionary<DomainProfile, UnwrappedCredentialResult> unwrappedList = new Dictionary<DomainProfile, UnwrappedCredentialResult>();
            if (store != null)
            {
                foreach (DomainProfile dp in store.Profiles)
                {
                    if (File.Exists(GetProfileCredFilePath(dp)))
                    {
                        UnwrappedCredentialResult res = UnprotectProfileCredentialVault(dp, currentPassphrase);
                        if (!res.Success)
                        {
                            throw new CryptographicException("Could not open saved credentials for profile '" + dp.Name + "': " + res.Error);
                        }
                        unwrappedList[dp] = res;
                    }
                }
            }

            LocalSecretHelper.DeleteFileSafe(MasterVaultFilePath);

            int count = 0;
            foreach (KeyValuePair<DomainProfile, UnwrappedCredentialResult> kv in unwrappedList)
            {
                SaveProfileCredentialVault(kv.Key, kv.Value.TargetDomain, kv.Value.TargetServer, kv.Value.Username, kv.Value.Password, "");
                kv.Value.Password = null;
                count++;
            }
            return count;
        }

        public static int ClearAllSavedCredentials(DomainProfileStore store)
        {
            int cleared = 0;
            LocalSecretHelper.DeleteFileSafe(MasterVaultFilePath);
            if (store != null)
            {
                foreach (DomainProfile dp in store.Profiles)
                {
                    if (File.Exists(GetProfileCredFilePath(dp))) cleared++;
                    RemoveProfileCredentialVault(dp, false, "CLEARED", "Saved credentials cleared by administrator.");
                }
            }
            return cleared;
        }

        public static int ResetAllAppData(DomainProfileStore store)
        {
            int removedProfiles = 0;
            LocalSecretHelper.DeleteFileSafe(MasterVaultFilePath);

            if (store != null)
            {
                removedProfiles = store.Profiles.Count;
                foreach (DomainProfile dp in store.Profiles)
                {
                    LocalSecretHelper.DeleteFileSafe(GetProfileCredFilePath(dp));
                    LocalSecretHelper.DeleteFileSafe(GetProfileHealthFilePath(dp));
                }
                store.Profiles.Clear();
                store.ActiveProfileId = "";
            }

            try
            {
                string profilesRoot = Path.Combine(AppDataRoot, "Profiles");
                if (Directory.Exists(profilesRoot)) Directory.Delete(profilesRoot, true);
            }
            catch { }

            LocalSecretHelper.DeleteFileSafe(ProfilesJsonPath);
            LocalSecretHelper.DeleteFileSafe(MirrorProfilesJsonPath);
            LocalSecretHelper.DeleteFileSafe(Path.Combine(AppDataRoot, "settings.ini"));

            try
            {
                string mirrorDir = Path.GetDirectoryName(MirrorProfilesJsonPath);
                if (!string.IsNullOrEmpty(mirrorDir) && Directory.Exists(mirrorDir))
                {
                    Directory.Delete(mirrorDir, true);
                }
            }
            catch { }

            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(@"Software\AccountLockoutHelper", false);
            }
            catch { }

            return removedProfiles;
        }

        public static CredentialHealthMeta GetCredentialHealthMeta(DomainProfile profile)
        {
            CredentialHealthMeta meta = new CredentialHealthMeta();
            if (profile == null) return meta;
            string hp = GetProfileHealthFilePath(profile);
            if (File.Exists(hp))
            {
                try
                {
                    Dictionary<string, object> dict = MiniJson.Deserialize(File.ReadAllText(hp, Encoding.UTF8)) as Dictionary<string, object>;
                    if (dict != null)
                    {
                        meta.HasSavedCred = MiniJson.GetBool(dict, "HasSavedCred", false);
                        meta.Username = MiniJson.GetString(dict, "Username", profile.AdminUsername ?? "");
                        meta.TargetDomain = MiniJson.GetString(dict, "TargetDomain", profile.TargetDomain ?? "");
                        meta.TargetServer = MiniJson.GetString(dict, "TargetServer", profile.TargetServer ?? "");
                        meta.RequirePassphrase = MiniJson.GetBool(dict, "RequirePassphrase", false);
                        meta.SavedAtUtc = MiniJson.GetString(dict, "SavedAtUtc", "");
                        meta.LastValidatedUtc = MiniJson.GetString(dict, "LastValidatedUtc", "");
                        meta.LastStatus = MiniJson.GetString(dict, "LastStatus", "NONE");
                        meta.LastDetail = MiniJson.GetString(dict, "LastDetail", "");
                        meta.CircuitBreakerTripped = MiniJson.GetBool(dict, "SafetyCleared", MiniJson.GetBool(dict, "CircuitBreakerTripped", false));
                        meta.CircuitBreakerReason = MiniJson.GetString(dict, "SafetyReason", MiniJson.GetString(dict, "CircuitBreakerReason", ""));
                    }
                }
                catch { }
            }
            bool credExists = File.Exists(GetProfileCredFilePath(profile));
            meta.HasSavedCred = credExists;
            return meta;
        }

        public static void SaveCredentialHealthMeta(DomainProfile profile, CredentialHealthMeta meta)
        {
            if (profile == null || meta == null) return;
            try
            {
                string dir = GetProfileDir(profile);
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                Dictionary<string, object> dict = new Dictionary<string, object>();
                dict["HasSavedCred"] = meta.HasSavedCred;
                dict["Username"] = meta.Username ?? "";
                dict["TargetDomain"] = meta.TargetDomain ?? "";
                dict["TargetServer"] = meta.TargetServer ?? "";
                dict["RequirePassphrase"] = meta.RequirePassphrase;
                dict["SavedAtUtc"] = meta.SavedAtUtc ?? "";
                dict["LastValidatedUtc"] = meta.LastValidatedUtc ?? "";
                dict["LastStatus"] = meta.LastStatus ?? "NONE";
                dict["LastDetail"] = meta.LastDetail ?? "";
                dict["SafetyCleared"] = meta.CircuitBreakerTripped;
                dict["SafetyReason"] = meta.CircuitBreakerReason ?? "";
                string hp = GetProfileHealthFilePath(profile);
                LocalSecretHelper.WriteTextAtomically(hp, MiniJson.Serialize(dict));
            }
            catch { }
        }

        public static void SaveProfileCredentialVault(DomainProfile profile, string domain, string server, string username, string password, string masterPassphrase)
        {
            if (profile == null) throw new ArgumentNullException("profile");
            string dir = GetProfileDir(profile);
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);

            string nowUtc = DateTime.UtcNow.ToString("o");
            Dictionary<string, object> secretDict = new Dictionary<string, object>();
            secretDict["TargetDomain"] = domain ?? "";
            secretDict["TargetServer"] = server ?? "";
            secretDict["Username"] = username ?? "";
            secretDict["Password"] = password ?? "";
            secretDict["SavedAtUtc"] = nowUtc;
            byte[] payloadBytes = Encoding.UTF8.GetBytes(MiniJson.Serialize(secretDict));

            bool usePass = !string.IsNullOrEmpty(masterPassphrase);
            if (!usePass && GetMasterVaultMeta().Enabled)
            {
                throw new InvalidOperationException("Master Passphrase is enabled. Unlock or enter the Master Passphrase before saving encrypted credentials.");
            }
            byte[] scopeTag;
            string passSaltB64 = "";
            int passIters = LocalSecretHelper.DEFAULT_KDF_ITERATIONS;

            if (usePass)
            {
                byte[] salt;
                LocalSecretHelper.CreatePassphraseSaltAndKey(masterPassphrase, passIters, out salt, out scopeTag);
                passSaltB64 = Convert.ToBase64String(salt);
            }
            else
            {
                scopeTag = BuildProfileTag(profile.Id);
            }

            Dictionary<string, object> env;
            try
            {
                env = LocalSecretHelper.ProtectUserBytes(payloadBytes, scopeTag);
            }
            finally
            {
                Array.Clear(payloadBytes, 0, payloadBytes.Length);
                Array.Clear(scopeTag, 0, scopeTag.Length);
            }

            env["SchemaVersion"] = 4;
            env["TargetDomain"] = domain ?? "";
            env["TargetServer"] = server ?? "";
            env["Username"] = username ?? "";
            env["RequirePassphrase"] = usePass;
            env["PassSaltB64"] = passSaltB64;
            env["PassIterations"] = passIters;
            env["SavedAtUtc"] = nowUtc;

            string credPath = GetProfileCredFilePath(profile);
            LocalSecretHelper.WriteTextAtomically(credPath, MiniJson.Serialize(env));

            CredentialHealthMeta hm = new CredentialHealthMeta();
            hm.HasSavedCred = true;
            hm.Username = username ?? "";
            hm.TargetDomain = domain ?? "";
            hm.TargetServer = server ?? "";
            hm.RequirePassphrase = usePass;
            hm.SavedAtUtc = nowUtc;
            hm.LastValidatedUtc = "";
            hm.LastStatus = "SAVED";
            hm.LastDetail = usePass
                ? "Saved with Windows User Protection + Master Passphrase."
                : "Saved with Windows User Protection (CurrentUser).";
            hm.CircuitBreakerTripped = false;
            hm.CircuitBreakerReason = "";
            SaveCredentialHealthMeta(profile, hm);
        }

        public static UnwrappedCredentialResult UnprotectProfileCredentialVault(DomainProfile profile, string masterPassphrase)
        {
            UnwrappedCredentialResult res = new UnwrappedCredentialResult();
            string credPath = GetProfileCredFilePath(profile);
            if (!File.Exists(credPath))
            {
                res.Error = "No saved credentials found for this profile.";
                return res;
            }

            try
            {
                Dictionary<string, object> fileDict = MiniJson.Deserialize(File.ReadAllText(credPath, Encoding.UTF8)) as Dictionary<string, object>;
                if (fileDict == null)
                {
                    res.Corrupt = true;
                    res.Error = "Saved credential file format is invalid.";
                    return res;
                }

                bool reqPass = MiniJson.GetBool(fileDict, "RequirePassphrase", false);
                byte[] scopeTag;
                if (reqPass)
                {
                    if (string.IsNullOrEmpty(masterPassphrase))
                    {
                        res.NeedsPassphrase = true;
                        res.Error = "Master Passphrase required to open saved credentials.";
                        return res;
                    }
                    byte[] salt = Convert.FromBase64String(MiniJson.GetString(fileDict, "PassSaltB64", ""));
                    int iters = MiniJson.GetInt(fileDict, "PassIterations", LocalSecretHelper.DEFAULT_KDF_ITERATIONS);
                    scopeTag = LocalSecretHelper.DerivePassphraseKey(masterPassphrase, salt, iters);
                }
                else
                {
                    scopeTag = BuildProfileTag(profile.Id);
                }

                byte[] plainBytes;
                try
                {
                    plainBytes = LocalSecretHelper.UnprotectUserBytes(fileDict, scopeTag);
                }
                catch (Exception ex)
                {
                    if (reqPass)
                    {
                        res.NeedsPassphrase = true;
                        res.Error = "Master Passphrase incorrect or Windows user scope mismatch.";
                    }
                    else
                    {
                        res.Corrupt = true;
                        res.Error = ex.Message;
                    }
                    return res;
                }
                finally
                {
                    Array.Clear(scopeTag, 0, scopeTag.Length);
                }

                string innerJson;
                try
                {
                    innerJson = Encoding.UTF8.GetString(plainBytes);
                }
                finally
                {
                    Array.Clear(plainBytes, 0, plainBytes.Length);
                }

                Dictionary<string, object> secretDict = MiniJson.Deserialize(innerJson) as Dictionary<string, object>;
                if (secretDict == null)
                {
                    res.Corrupt = true;
                    res.Error = "Saved credential payload could not be parsed.";
                    return res;
                }

                res.Success = true;
                res.TargetDomain = MiniJson.GetString(secretDict, "TargetDomain", profile.TargetDomain ?? "");
                res.TargetServer = MiniJson.GetString(secretDict, "TargetServer", profile.TargetServer ?? "");
                res.Username = MiniJson.GetString(secretDict, "Username", profile.AdminUsername ?? "");
                res.Password = MiniJson.GetString(secretDict, "Password", "");
                res.SavedAtUtc = MiniJson.GetString(secretDict, "SavedAtUtc", "");
                return res;
            }
            catch (Exception ex)
            {
                res.Corrupt = true;
                res.Error = ex.Message;
                return res;
            }
        }

        public static void RemoveProfileCredentialVault(DomainProfile profile, bool tripCircuitBreaker, string statusCode, string reason)
        {
            if (profile == null) return;
            LocalSecretHelper.DeleteFileSafe(GetProfileCredFilePath(profile));
            CredentialHealthMeta hm = GetCredentialHealthMeta(profile);
            hm.HasSavedCred = false;
            hm.RequirePassphrase = false;
            hm.LastValidatedUtc = DateTime.UtcNow.ToString("o");
            hm.LastStatus = string.IsNullOrEmpty(statusCode) ? "NONE" : statusCode;
            hm.LastDetail = reason ?? "Saved credentials cleared.";
            hm.CircuitBreakerTripped = tripCircuitBreaker;
            hm.CircuitBreakerReason = tripCircuitBreaker ? (reason ?? "1-Attempt safety guard cleared invalid credentials.") : "";
            SaveCredentialHealthMeta(profile, hm);
        }

        // -----------------------------------------------------------------
        // ZERO-CREDENTIAL NETWORK PROBE, NIC SUFFIX DETECTION & 1-STRIKE VALIDATION
        // -----------------------------------------------------------------
        public static List<string> GetLiveNicDnsSuffixes()
        {
            List<string> suffixes = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                foreach (NetworkInterface nic in nics)
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    IPInterfaceProperties props = nic.GetIPProperties();
                    if (props != null && !string.IsNullOrEmpty(props.DnsSuffix))
                    {
                        string s = props.DnsSuffix.Trim().ToLowerInvariant();
                        if (!string.IsNullOrEmpty(s) && seen.Add(s))
                        {
                            suffixes.Add(s);
                        }
                    }
                }
            }
            catch { }

            try
            {
                IPGlobalProperties ipProps = IPGlobalProperties.GetIPGlobalProperties();
                if (ipProps != null && !string.IsNullOrEmpty(ipProps.DomainName))
                {
                    string primaryDom = ipProps.DomainName.Trim().ToLowerInvariant();
                    if (!string.IsNullOrEmpty(primaryDom) && seen.Add(primaryDom))
                    {
                        suffixes.Add(primaryDom);
                    }
                }
            }
            catch { }

            return suffixes;
        }

        public static List<string> GetActiveNetworkDnsSuffixes()
        {
            return GetLiveNicDnsSuffixes();
        }

        public static string GetJoinedComputerDomainSafe()
        {
            try
            {
                IPGlobalProperties ipProps = IPGlobalProperties.GetIPGlobalProperties();
                if (ipProps != null && !string.IsNullOrEmpty(ipProps.DomainName))
                {
                    return ipProps.DomainName.Trim();
                }
            }
            catch { }

            try
            {
                Domain compDom = Domain.GetComputerDomain();
                if (compDom != null && !string.IsNullOrEmpty(compDom.Name))
                    return compDom.Name.Trim();
            }
            catch { }

            try
            {
                string envDom = Environment.GetEnvironmentVariable("USERDNSDOMAIN");
                if (!string.IsNullOrEmpty(envDom)) return envDom.Trim();
            }
            catch { }

            try
            {
                string userDom = Environment.UserDomainName;
                string machine = Environment.MachineName;
                if (!string.IsNullOrEmpty(userDom) && !string.Equals(userDom.Trim(), machine, StringComparison.OrdinalIgnoreCase))
                {
                    return userDom.Trim();
                }
            }
            catch { }

            return "";
        }

        public static bool DomainsMatch(string d1, string d2)
        {
            if (string.IsNullOrEmpty(d1) || string.IsNullOrEmpty(d2)) return false;
            string a = d1.Trim().ToLowerInvariant();
            string b = d2.Trim().ToLowerInvariant();
            if (a == b) return true;
            if (a.EndsWith("." + b, StringComparison.OrdinalIgnoreCase) || b.EndsWith("." + a, StringComparison.OrdinalIgnoreCase))
                return true;

            string[] pa = a.Split('.');
            string[] pb = b.Split('.');
            if (pa.Length == 1 && pb.Length >= 2)
            {
                int limit = pb.Length - 1;
                for (int i = 0; i < limit; i++)
                {
                    if (string.Equals(pa[0], pb[i], StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
            else if (pb.Length == 1 && pa.Length >= 2)
            {
                int limit = pa.Length - 1;
                for (int i = 0; i < limit; i++)
                {
                    if (string.Equals(pb[0], pa[i], StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
            return false;
        }

        private static bool IsInternalDomainName(string name)
        {
            if (string.IsNullOrEmpty(name)) return false;
            string low = name.Trim().ToLowerInvariant();
            if (!low.Contains(".")) return true;
            return low.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                   low.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ||
                   low.EndsWith(".corp", StringComparison.OrdinalIgnoreCase) ||
                   low.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
                   low.EndsWith(".home", StringComparison.OrdinalIgnoreCase) ||
                   low.EndsWith(".intranet", StringComparison.OrdinalIgnoreCase);
        }

        public static NetworkProbeResult TestDomainNetworkReachable(string targetDomain, string targetServer, List<string> nicSuffixes)
        {
            NetworkProbeResult res = new NetworkProbeResult();
            res.Domain = !string.IsNullOrEmpty(targetDomain) ? targetDomain.Trim() : (targetServer ?? "").Trim();

            string dom = (targetDomain ?? "").Trim();
            string srv = (targetServer ?? "").Trim();
            string hostToCheck = !string.IsNullOrEmpty(srv) ? srv : dom;

            if (nicSuffixes != null && !string.IsNullOrEmpty(res.Domain))
            {
                foreach (string suf in nicSuffixes)
                {
                    if (DomainsMatch(res.Domain, suf))
                    {
                        res.MatchesNicSuffix = true;
                        break;
                    }
                }
            }

            // 1. Native managed AD DC Locator (zero raw port scanning, zero child processes, zero logon attempts)
            if (!string.IsNullOrEmpty(dom))
            {
                try
                {
                    DirectoryContext dctx = new DirectoryContext(DirectoryContextType.Domain, dom);
                    DomainController dc = DomainController.FindOne(dctx);
                    if (dc != null && !string.IsNullOrEmpty(dc.Name))
                    {
                        res.Reachable = true;
                        res.Reason = "DC Locator found " + dc.Name;
                        return res;
                    }
                }
                catch { }

                // If targetDomain is a single-label NetBIOS name (e.g. hpsk12) matching a NIC DNS suffix (e.g. hpsk12.local), test that FQDN too
                if (!dom.Contains(".") && nicSuffixes != null)
                {
                    foreach (string suf in nicSuffixes)
                    {
                        if (!DomainsMatch(dom, suf)) continue;
                        try
                        {
                            DirectoryContext fctx = new DirectoryContext(DirectoryContextType.Domain, suf);
                            DomainController dc = DomainController.FindOne(fctx);
                            if (dc != null && !string.IsNullOrEmpty(dc.Name))
                            {
                                res.Reachable = true;
                                res.Reason = "DC Locator found " + dc.Name + " via " + suf;
                                return res;
                            }
                        }
                        catch { }
                    }
                }
            }

            // 2. Native managed AD DirectoryServer check when host looks like a specific DC FQDN
            if (!string.IsNullOrEmpty(hostToCheck) && hostToCheck.Contains("."))
            {
                try
                {
                    DirectoryContext sctx = new DirectoryContext(DirectoryContextType.DirectoryServer, hostToCheck);
                    DomainController dc = DomainController.GetDomainController(sctx);
                    if (dc != null && !string.IsNullOrEmpty(dc.Name))
                    {
                        res.Reachable = true;
                        res.Reason = "DC Server located (" + dc.Name + ")";
                        return res;
                    }
                }
                catch { }
            }

            // 3. Managed DNS resolution + single ICMP Ping fallback (handles NetBIOS names & isolated subnets)
            if (!string.IsNullOrEmpty(hostToCheck))
            {
                try
                {
                    IPAddress[] addrs = Dns.GetHostAddresses(hostToCheck);
                    if (addrs != null && addrs.Length > 0)
                    {
                        try
                        {
                            using (Ping p = new Ping())
                            {
                                PingReply reply = p.Send(addrs[0], 700);
                                if (reply != null && reply.Status == IPStatus.Success)
                                {
                                    res.Reachable = true;
                                    res.Reason = string.Format("DNS + Ping online ({0}, {1}ms)", addrs[0], reply.RoundtripTime);
                                    return res;
                                }
                            }
                        }
                        catch { }

                        if (res.MatchesNicSuffix || IsInternalDomainName(hostToCheck))
                        {
                            res.Reachable = true;
                            res.Reason = "Internal DNS resolved (" + addrs[0] + ")";
                            return res;
                        }
                    }
                }
                catch { }
            }

            res.Reachable = false;
            res.Reason = "No AD Domain Controller located";
            return res;
        }

        public static List<DomainProfile> GetOrderedProbeCandidateProfiles(DomainProfileStore store, DomainProfile activeProfile, List<string> nicSuffixes)
        {
            List<DomainProfile> ordered = new List<DomainProfile>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            Action<DomainProfile> addIfReady = delegate(DomainProfile p)
            {
                if (p == null || seen.Contains(p.Id)) return;
                if (string.IsNullOrEmpty(p.TargetDomain) && string.IsNullOrEmpty(p.TargetServer)) return;
                seen.Add(p.Id);
                ordered.Add(p);
            };

            if (store != null && nicSuffixes != null && nicSuffixes.Count > 0)
            {
                foreach (DomainProfile pr in store.Profiles)
                {
                    if (string.IsNullOrEmpty(pr.TargetDomain)) continue;
                    foreach (string suf in nicSuffixes)
                    {
                        if (DomainsMatch(pr.TargetDomain, suf))
                        {
                            addIfReady(pr);
                            break;
                        }
                    }
                }
            }

            addIfReady(activeProfile);
            if (store != null)
            {
                foreach (DomainProfile pr in store.Profiles) addIfReady(pr);
            }
            return ordered;
        }

        public static bool TestIsBadCredentialError(string errorMessage)
        {
            if (string.IsNullOrEmpty(errorMessage)) return false;
            string low = errorMessage.ToLowerInvariant();
            return low.Contains("logon failure") ||
                   low.Contains("unknown user name or bad password") ||
                   low.Contains("invalid credentials") ||
                   low.Contains("the user name or password is incorrect") ||
                   low.Contains("0x8007052e") ||
                   low.Contains("8009030c") ||
                   low.Contains("error 1326") ||
                   low.Contains("error [1326]") ||
                   low.Contains("account is currently locked out") ||
                   low.Contains("error [1909]") ||
                   low.Contains("0x80070775") ||
                   low.Contains("error 52e");
        }

        public static CredValidationResult ValidateStoredCredential(DomainProfile profile, string masterPassphrase, bool testBind, NetworkProbeResult precomputedProbe)
        {
            CredValidationResult outRes = new CredValidationResult();
            if (profile == null)
            {
                outRes.Status = "NONE";
                outRes.Detail = "No profile selected.";
                return outRes;
            }

            CredentialHealthMeta hm = GetCredentialHealthMeta(profile);
            if (hm.CircuitBreakerTripped)
            {
                outRes.Tripped = true;
                outRes.Status = "TRIPPED";
                outRes.Detail = "1-Strike Circuit Breaker active: " + hm.CircuitBreakerReason;
                return outRes;
            }

            if (!hm.HasSavedCred)
            {
                outRes.Status = "NONE";
                outRes.Detail = "No saved encrypted credentials stored for this profile.";
                return outRes;
            }

            List<string> suffixes = GetActiveNetworkDnsSuffixes();
            NetworkProbeResult probe = precomputedProbe ?? TestDomainNetworkReachable(profile.TargetDomain, profile.TargetServer, suffixes);
            if (!probe.Reachable)
            {
                outRes.Status = "OFFLINE";
                outRes.Detail = string.Format("Domain '{0}' unreachable ({1}). Zero AD logon attempts sent.", profile.TargetDomain, probe.Reason);
                if (!string.Equals(hm.LastStatus, "OFFLINE", StringComparison.OrdinalIgnoreCase))
                {
                    hm.LastStatus = "OFFLINE";
                    hm.LastDetail = outRes.Detail;
                    hm.LastValidatedUtc = DateTime.UtcNow.ToString("o");
                    SaveCredentialHealthMeta(profile, hm);
                }
                return outRes;
            }

            UnwrappedCredentialResult unwrapped = UnprotectProfileCredentialVault(profile, masterPassphrase);
            if (!unwrapped.Success)
            {
                if (unwrapped.NeedsPassphrase)
                {
                    outRes.NeedsPassphrase = true;
                    outRes.Status = "PASSPHRASE_REQUIRED";
                    outRes.Detail = unwrapped.Error;
                }
                else if (unwrapped.Corrupt)
                {
                    RemoveProfileCredentialVault(profile, true, "CORRUPT", "Vault could not be decrypted: " + unwrapped.Error);
                    outRes.Tripped = true;
                    outRes.Status = "CORRUPT";
                    outRes.Detail = "Saved AD vault could not be decrypted and was securely wiped.";
                }
                else
                {
                    outRes.Status = "NONE";
                    outRes.Detail = unwrapped.Error;
                }
                return outRes;
            }

            string target = !string.IsNullOrEmpty(unwrapped.TargetServer) ? unwrapped.TargetServer : unwrapped.TargetDomain;
            if (!IsValidRemoteTarget(target) || !DomainsMatch(unwrapped.TargetDomain, profile.TargetDomain) ||
                !DomainsMatch(target, string.IsNullOrWhiteSpace(profile.TargetServer) ? profile.TargetDomain : profile.TargetServer) ||
                string.IsNullOrWhiteSpace(unwrapped.Username) || string.IsNullOrEmpty(unwrapped.Password))
            {
                outRes.Status = "PROFILE_MISMATCH";
                outRes.Detail = "The saved credentials do not match this profile. Re-enter them for the selected domain.";
                unwrapped.Password = null;
                return outRes;
            }

            if (!testBind)
            {
                outRes.Healthy = true;
                outRes.Status = "HEALTHY";
                outRes.TargetDomain = unwrapped.TargetDomain;
                outRes.Username = unwrapped.Username;
                outRes.Password = unwrapped.Password;
                outRes.Detail = "Vault decrypted & domain reachable (" + probe.Reason + ").";
                return outRes;
            }

            // At most ONE live RootDSE validation bind attempt (1-Strike Circuit Breaker)
            try
            {
                bool isIpTarget = Regex.IsMatch(target.Trim(), @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");
                AuthenticationTypes bindFlags = isIpTarget
                    ? (ProtectedLdap | AuthenticationTypes.ServerBind)
                    : ProtectedLdap;
                string path = "LDAP://" + target + "/RootDSE";
                using (DirectoryEntry rootDse = new DirectoryEntry(path, unwrapped.Username, unwrapped.Password, bindFlags))
                {
                    object unused = rootDse.NativeObject;
                }

                outRes.Healthy = true;
                outRes.Status = "HEALTHY";
                outRes.TargetDomain = unwrapped.TargetDomain;
                outRes.Username = unwrapped.Username;
                outRes.Password = unwrapped.Password;
                outRes.Detail = string.Format("HEALTHY: Validated against '{0}' ({1}).", target, probe.Reason);
                hm.LastStatus = "HEALTHY";
                hm.LastDetail = outRes.Detail;
                hm.LastValidatedUtc = DateTime.UtcNow.ToString("o");
                SaveCredentialHealthMeta(profile, hm);
            }
            catch (Exception ex)
            {
                if (TestIsBadCredentialError(ex.Message))
                {
                    RemoveProfileCredentialVault(profile, true, "TRIPPED", "1-Strike bind rejected: " + ex.Message);
                    outRes.Tripped = true;
                    outRes.Status = "CLEARED";
                    outRes.Detail = "Credential Safety Guard: AD rejected saved credentials. Saved password cleared immediately to prevent account lockout.";
                    unwrapped.Password = null;
                }
                else
                {
                    outRes.Status = "OFFLINE";
                    outRes.Detail = "Transient DC error during validation (" + ex.Message + "). Vault kept intact.";
                    unwrapped.Password = null;
                }
            }
            return outRes;
        }

        // -----------------------------------------------------------------
        // INPUT VALIDATION, ESCAPING & SAFE PARALLEL HELPERS
        // -----------------------------------------------------------------
        public static string EscapeLdapFilterValue(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            StringBuilder sb = new StringBuilder(value.Length);
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                switch (c)
                {
                    case '\\': sb.Append("\\5c"); break;
                    case '*': sb.Append("\\2a"); break;
                    case '(': sb.Append("\\28"); break;
                    case ')': sb.Append("\\29"); break;
                    case '\0': sb.Append("\\00"); break;
                    default: sb.Append(c); break;
                }
            }
            return sb.ToString();
        }

        public static string SanitizeXPathValue(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            StringBuilder sb = new StringBuilder(value.Length);
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c == '\'' || c == '"' || c == '[' || c == ']' || c < ' ') return "";
                sb.Append(c);
            }
            return sb.ToString();
        }

        public static bool IsValidRemoteTarget(string target)
        {
            if (string.IsNullOrEmpty(target)) return false;
            string t = target.Trim();
            if (t.Length == 0 || t.Length > 254) return false;
            if (t.StartsWith("-") || t.StartsWith("/")) return false;
            if (Regex.IsMatch(t, @"^[0-9.]+$"))
            {
                IPAddress ip;
                return Regex.IsMatch(t, @"^[0-9]{1,3}(\.[0-9]{1,3}){3}$") &&
                    IPAddress.TryParse(t, out ip);
            }
            return Regex.IsMatch(t, @"^(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?$");
        }

        public static bool IsValidSessionId(string sessionId)
        {
            if (string.IsNullOrWhiteSpace(sessionId)) return false;
            int id;
            return int.TryParse(sessionId.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out id) && id > 0;
        }

        public static bool IsValidGitHubRepoSlug(string repo)
        {
            if (string.IsNullOrEmpty(repo)) return false;
            return Regex.IsMatch(repo.Trim(), @"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$");
        }

        public static bool IsAllowedGitHubUrl(string url)
        {
            if (string.IsNullOrEmpty(url)) return false;
            Uri uri;
            if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out uri)) return false;
            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
            string host = (uri.Host ?? "").ToLowerInvariant();
            return host == "github.com" ||
                   host == "api.github.com" ||
                   host == "raw.githubusercontent.com" ||
                   host == "objects.githubusercontent.com" ||
                   host == "release-assets.githubusercontent.com";
        }

        public static void RunBoundedParallel<T>(IList<T> items, int maxConcurrency, Action<T> workerAction)
        {
            if (items == null || items.Count == 0 || workerAction == null) return;
            if (items.Count == 1 || maxConcurrency <= 1)
            {
                for (int i = 0; i < items.Count; i++)
                {
                    workerAction(items[i]);
                }
                return;
            }

            int nextIdx = -1;
            int workerCount = Math.Min(maxConcurrency, items.Count);
            int remaining = workerCount;
            using (ManualResetEvent doneEvt = new ManualResetEvent(false))
            {
                for (int w = 0; w < workerCount; w++)
                {
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            while (true)
                            {
                                int idx = Interlocked.Increment(ref nextIdx);
                                if (idx >= items.Count) break;
                                workerAction(items[idx]);
                            }
                        }
                        finally
                        {
                            if (Interlocked.Decrement(ref remaining) == 0)
                            {
                                doneEvt.Set();
                            }
                        }
                    });
                }
                doneEvt.WaitOne();
            }
        }

        // -----------------------------------------------------------------
        // SHARED GITHUB RELEASE & VERSION CHECKER
        // -----------------------------------------------------------------
        public static int CompareVersions(string v1, string v2)
        {
            try
            {
                string c1 = Regex.Replace(v1 ?? "0", @"[^\d\.]", "").Trim();
                string c2 = Regex.Replace(v2 ?? "0", @"[^\d\.]", "").Trim();
                Version ver1 = new Version(c1);
                Version ver2 = new Version(c2);
                return ver1.CompareTo(ver2);
            }
            catch
            {
                return string.Compare(v1, v2, StringComparison.OrdinalIgnoreCase);
            }
        }

        public static GitHubReleaseCheckResult QueryGitHubLatestRelease(string repoInput, string currentVersion, bool includeChangelog)
        {
            GitHubReleaseCheckResult res = new GitHubReleaseCheckResult();
            string trimmedRepo = string.IsNullOrEmpty(repoInput) ? "mkstewart88/AD-AccountLockoutHelper" : repoInput.Trim();
            if (!IsValidGitHubRepoSlug(trimmedRepo))
            {
                res.Repository = trimmedRepo;
                res.Error = "Invalid GitHub repository format. Use owner/repo (letters, numbers, '-', '_', '.').";
                return res;
            }
            string repo = trimmedRepo;
            res.Repository = repo;

            try
            {
                try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)(3072 | 12288); }
                catch
                {
                    ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;
                }

                List<string> candidateRepos = new List<string>();
                candidateRepos.Add(repo);
                if (!candidateRepos.Contains("mkstewart88/AD-AccountLockoutHelper"))
                    candidateRepos.Add("mkstewart88/AD-AccountLockoutHelper");
                if (!candidateRepos.Contains("mkstewart88/Account-Lockout-Helper"))
                    candidateRepos.Add("mkstewart88/Account-Lockout-Helper");

                foreach (string testRepo in candidateRepos)
                {
                    string relVer = null;
                    string mainVer = null;
                    string releaseName = null;
                    string releaseNotes = null;
                    string foundUrl = null;

                    // 1. Releases API (?per_page=1 avoids 404 when no published release exists yet)
                    try
                    {
                        string apiUrl = string.Format("https://api.github.com/repos/{0}/releases?per_page=1", testRepo);
                        using (WebClient wc = new WebClient())
                        {
                            wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater");
                            wc.Headers.Add("Accept", "application/vnd.github+json");
                            wc.Headers.Add("Cache-Control", "no-cache");
                            string json = wc.DownloadString(apiUrl);
                            object parsed = MiniJson.Deserialize(json);
                            List<object> relList = parsed as List<object>;
                            if (relList != null && relList.Count > 0)
                            {
                                Dictionary<string, object> firstRel = relList[0] as Dictionary<string, object>;
                                if (firstRel != null)
                                {
                                    string tagVal = MiniJson.GetString(firstRel, "tag_name", "");
                                    if (!string.IsNullOrEmpty(tagVal))
                                    {
                                        relVer = tagVal.TrimStart('v', 'V');
                                        releaseName = MiniJson.GetString(firstRel, "name", "");
                                        releaseNotes = MiniJson.GetString(firstRel, "body", "");
                                        object assetsObj;
                                        if (firstRel.TryGetValue("assets", out assetsObj))
                                        {
                                            List<object> assets = assetsObj as List<object>;
                                            if (assets != null)
                                            {
                                                foreach (object ao in assets)
                                                {
                                                    Dictionary<string, object> asset = ao as Dictionary<string, object>;
                                                    if (asset == null) continue;
                                                    string u = MiniJson.GetString(asset, "browser_download_url", "");
                                                    if (u.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                                                        u.IndexOf("MultiDomain", StringComparison.OrdinalIgnoreCase) >= 0)
                                                    {
                                                        foundUrl = u;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    catch { }

                    // 2. Always check main/VERSION (and fallback master/VERSION) with cache-buster
                    string ts = DateTime.UtcNow.Ticks.ToString();
                    string[] branches = new string[] { "main", "master" };
                    string foundBranch = "main";
                    foreach (string br in branches)
                    {
                        try
                        {
                            string rawUrl = string.Format("https://raw.githubusercontent.com/{0}/{1}/VERSION?t={2}", testRepo, br, ts);
                            using (WebClient wc = new WebClient())
                            {
                                wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater");
                                wc.Headers.Add("Cache-Control", "no-cache");
                                string v = wc.DownloadString(rawUrl);
                                if (!string.IsNullOrWhiteSpace(v))
                                {
                                    mainVer = v.Trim().TrimStart('v', 'V');
                                    foundBranch = br;
                                    break;
                                }
                            }
                        }
                        catch { }
                    }

                    string chosenVer = relVer;
                    if (string.IsNullOrEmpty(chosenVer))
                    {
                        chosenVer = mainVer;
                    }
                    else if (!string.IsNullOrEmpty(mainVer) && CompareVersions(mainVer, relVer) > 0)
                    {
                        chosenVer = mainVer;
                        foundUrl = null; // main branch is ahead of compiled release tag; compile from main source
                    }

                    if (!string.IsNullOrEmpty(chosenVer))
                    {
                        if (includeChangelog && string.IsNullOrEmpty(releaseNotes))
                        {
                            try
                            {
                                string clUrl = string.Format("https://raw.githubusercontent.com/{0}/{1}/CHANGELOG.md?t={2}", testRepo, foundBranch, ts);
                                using (WebClient cwc = new WebClient())
                                {
                                    cwc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater");
                                    cwc.Headers.Add("Cache-Control", "no-cache");
                                    string cl = cwc.DownloadString(clUrl);
                                    if (!string.IsNullOrWhiteSpace(cl))
                                    {
                                        Match cm = Regex.Match(cl, @"(##\s*\[" + Regex.Escape(chosenVer) + @"\][\s\S]*?)(?=\n##\s*\[|\Z)");
                                        releaseNotes = cm.Success ? cm.Groups[1].Value.Trim() : cl.Trim();
                                    }
                                }
                            }
                            catch { }
                        }

                        res.Success = true;
                        res.Repository = testRepo;
                        res.LatestVersion = chosenVer;
                        res.ReleaseName = releaseName;
                        res.ChangelogText = releaseNotes;
                        res.ExeDownloadUrl = foundUrl;
                        res.IsNewer = CompareVersions(chosenVer, currentVersion) > 0;
                        return res;
                    }
                }

                res.Error = "Could not contact GitHub repository releases or retrieve version tag. Verify internet connection.";
            }
            catch (Exception ex)
            {
                res.Error = "Error contacting GitHub: " + ex.Message;
            }
            return res;
        }
    }

    public class MainForm : Form
    {
        private List<UserRecord> _currentLockedUsers = new List<UserRecord>();
        private List<UserRecord> _historicalUsers = new List<UserRecord>();
        private List<string> _discoveredDCs = new List<string>();
        private string _domainName = null;
        private UserRecord _selectedUser = null;
        private string _selectedComputer = null;
        private string _liveQueryHost = null;
        private QUserSessionItem _selectedSession = null;

        // Custom Domain, Profiles & Credential Authentication
        private DomainProfileStore _domainStore = new DomainProfileStore();
        private DomainProfile _activeProfile = null;
        private string _sessionMasterPassphrase = "";
        private bool _loadedFromVault = false;
        private string _customDomain = null;
        private string _customUsername = null;
        private string _customPassword = null;
        private bool _useCustomCredentials = false;
        private string _savedDomain = "";
        private string _savedUsername = "";
        private Button _btnSwitchDomain;
        private Button _btnMasterPassphrase;

        // Application Updater & GitHub Configuration
        public const string APP_VERSION = "1.3.0";
        private string _savedGitHubRepo = "mkstewart88/AD-AccountLockoutHelper";
        private Button _btnGitHub;
        private Button _btnUpdate;
        private Button _btnQuickRefresh;
        private bool _startupUpdateAvailable = false;
        private string _startupLatestVersion = "";
        private string _startupReleaseNotes = "";
        private string _startupDownloadUrl = "";

        // UI Controls - Column 1: Accounts
        private TextBox _txtAccountFilter;
        private ComboBox _cboScanWindow;
        private int _scanWindowDays = 7;
        private bool _suppressScanWindowChange = false;
        private ListBox _lstCurrentAccounts;
        private ListBox _lstHistoricalAccounts;
        private Button _btnUnlock;
        private RichTextBox _rtbAccountDetails;
        private Button _btnCopyAccount;
        private Button _btnCopyTicket;
        private Button _btnRefreshLockouts;

        // UI Controls - Column 2: Caller Computers & Notable IPs
        private ListBox _lstCallerComputers;
        private ListBox _lstNotableIPs;
        private RichTextBox _rtbComputerDetails;
        private Button _btnRefreshComputer;
        private Button _btnCopyComputer;
        private Button _btnRebootComputer;

        // UI Controls - Column 3: Current Sessions
        private ListView _lvSessions;
        private Button _btnRefreshSessions;
        private Button _btnLogoffUser;
        private Button _btnResetPassword;

        // Status Strip
        private ToolStripStatusLabel _statusLabel;
        private ToolStripStatusLabel _countsLabel;
        private ToolStripStatusLabel _domainInfoLabel;
        private ToolStripStatusLabel _authModeLabel;
        private ToolStripStatusLabel _versionLabel;
        private ToolStripProgressBar _progressBar;
        private bool _isStartupDetectBusy = false;
        private bool _isScanBusy = false;
        private bool _isAccountBusy = false;
        private bool _isQuserBusy = false;
        private int _scanLoadSeq = 0;
        private int _accountLoadSeq = 0;
        private int _quserLoadSeq = 0;

        // Cached Fonts & In-Session DNS PTR Cache
        private Font _rtbRegularFont;
        private Font _rtbBoldFont;
        private Font _listBoldFont;
        private readonly object _ptrCacheLock = new object();
        private Dictionary<string, string> _ptrCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        private void UpdateProgressBarVisibility()
        {
            if (_progressBar != null && !this.IsDisposed)
            {
                _progressBar.Visible = _isStartupDetectBusy || _isScanBusy || _isAccountBusy || _isQuserBusy;
            }
        }

        // Theme Support
        private bool _isDarkMode = false;
        private Button _btnThemeToggle;
        private Panel _headerPanel;
        private Label _lblTitle;
        private StatusStrip _statusStrip;
        private ToolTip _toolTip;

        private class AuthSnapshot
        {
            public bool UseCustomCredentials { get; set; }
            public string CustomDomain { get; set; }
            public string ResolvedDomain { get; set; }
            public string CustomUsername { get; set; }
            public string CustomPassword { get; set; }
            public bool LoadedFromVault { get; set; }
            public DomainProfile ActiveProfile { get; set; }
        }

        private AuthSnapshot CaptureAuthSnapshot()
        {
            return new AuthSnapshot
            {
                UseCustomCredentials = _useCustomCredentials,
                CustomDomain = _customDomain,
                ResolvedDomain = _domainName,
                CustomUsername = _customUsername,
                CustomPassword = _customPassword,
                LoadedFromVault = _loadedFromVault,
                ActiveProfile = _activeProfile
            };
        }

        private class HistoricalAdInfo
        {
            public bool IsDisabled { get; set; }
            public string DisplayName { get; set; }
            public string UserPrincipalName { get; set; }
            public string Email { get; set; }
            public string Department { get; set; }
            public string Title { get; set; }
            public int BadPwdCount { get; set; }
            public DateTime? PasswordLastSet { get; set; }
            public DateTime? LastBadPasswordAttempt { get; set; }
            public DateTime? LastLogonTimestamp { get; set; }
            public DateTime? AccountExpires { get; set; }
            public bool MustChangeAtNextLogon { get; set; }
            public bool PasswordNeverExpires { get; set; }
            public List<string> MemberOfGroups { get; set; }
            public string ResultantPSO { get; set; }
        }

        public MainForm()
        {
            LoadSavedSettings();
            _domainStore = DomainProfileManager.LoadProfiles(_savedDomain, _savedUsername);
            _activeProfile = DomainProfileManager.GetActiveProfile(_domainStore);
            InitializeComponent();
            if (_isDarkMode) ApplyTheme(true);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _customPassword = null;
                _sessionMasterPassphrase = "";
                if (_rtbRegularFont != null) { _rtbRegularFont.Dispose(); _rtbRegularFont = null; }
                if (_rtbBoldFont != null) { _rtbBoldFont.Dispose(); _rtbBoldFont = null; }
                if (_listBoldFont != null) { _listBoldFont.Dispose(); _listBoldFont = null; }
                if (_toolTip != null) { _toolTip.Dispose(); _toolTip = null; }
            }
            base.Dispose(disposing);
        }

        private void InitializeComponent()
        {
            _toolTip = new ToolTip();
            this.Text = string.Format("Account Lockout Helper & Root Cause Investigator - Multi-Domain Edition (v{0})", APP_VERSION);
            this.Size = new Size(1680, 960);
            this.MinimumSize = new Size(1280, 760);
            this.WindowState = FormWindowState.Maximized;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.Font = new Font("Segoe UI", 9.5F, FontStyle.Regular, GraphicsUnit.Point);
            this.BackColor = Color.FromArgb(243, 246, 250);
            this.KeyPreview = true;

            // -------------------------------------------------------------
            // Main Vertical Layout (Header, 3-Column Working Area, Status Bar)
            // -------------------------------------------------------------
            TableLayoutPanel mainLayout = new TableLayoutPanel();
            mainLayout.Dock = DockStyle.Fill;
            mainLayout.ColumnCount = 1;
            mainLayout.RowCount = 3;
            mainLayout.Padding = new Padding(10);
            mainLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            mainLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 68F));  // Header
            mainLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F)); // 3 Columns
            mainLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 32F));  // Status Bar
            this.Controls.Add(mainLayout);

            // -------------------------------------------------------------
            // Header
            // -------------------------------------------------------------
            Panel headerPanel = new Panel();
            headerPanel.Dock = DockStyle.Fill;
            headerPanel.BackColor = Color.White;
            headerPanel.BorderStyle = BorderStyle.FixedSingle;

            Label lblTitle = new Label();
            lblTitle.Text = "Account Lockout Helper";
            lblTitle.Font = new Font("Segoe UI", 16F, FontStyle.Bold);
            lblTitle.ForeColor = Color.FromArgb(15, 23, 42);
            lblTitle.AutoSize = true;
            lblTitle.Location = new Point(14, 18);

            // Toolbar Order (Left -> Right): Version > GitHub Icon > Switch Domain > Passphrase > Dark Mode > Refresh Forensics
            _btnUpdate = new Button();
            _btnUpdate.UseMnemonic = false;
            _btnUpdate.Text = "v" + APP_VERSION;
            _btnUpdate.AccessibleName = string.Format("Installed Version v{0} - Check for Updates", APP_VERSION);
            _btnUpdate.Size = new Size(130, 34);
            _btnUpdate.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnUpdate.Location = new Point(headerPanel.Width - 856, 16);
            _btnUpdate.BackColor = Color.FromArgb(226, 232, 240);
            _btnUpdate.ForeColor = Color.FromArgb(2, 132, 199);
            _btnUpdate.FlatStyle = FlatStyle.Flat;
            _btnUpdate.FlatAppearance.BorderColor = Color.FromArgb(148, 163, 184);
            _btnUpdate.Font = new Font("Segoe UI", 8.5F, FontStyle.Bold);
            _btnUpdate.Cursor = Cursors.Hand;
            _btnUpdate.Click += (s, e) => CheckForUpdatesClick(s, e);
            _toolTip.SetToolTip(_btnUpdate, string.Format("Installed: v{0} - Checking GitHub for updates... Click to open updater & changelog.", APP_VERSION));

            _btnGitHub = new Button();
            _btnGitHub.Text = "";
            _btnGitHub.AccessibleName = "Open GitHub Repository";
            _btnGitHub.UseMnemonic = false;
            _btnGitHub.Size = new Size(36, 34);
            _btnGitHub.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnGitHub.Location = new Point(headerPanel.Width - 716, 16);
            _btnGitHub.BackColor = Color.FromArgb(241, 245, 249);
            _btnGitHub.ForeColor = Color.FromArgb(15, 23, 42);
            _btnGitHub.FlatStyle = FlatStyle.Flat;
            _btnGitHub.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnGitHub.Cursor = Cursors.Hand;
            _btnGitHub.Paint += (s, e) => PaintGitHubOctocat(s as Control, e);
            _btnGitHub.Click += (s, e) => OpenGitHubClick(s, e);
            _toolTip.SetToolTip(_btnGitHub, "Open GitHub repository in your default web browser.");

            _btnSwitchDomain = new Button();
            _btnSwitchDomain.Text = "Switch Domain / Auth";
            _btnSwitchDomain.Size = new Size(164, 34);
            _btnSwitchDomain.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnSwitchDomain.Location = new Point(headerPanel.Width - 660, 16);
            _btnSwitchDomain.BackColor = Color.FromArgb(241, 245, 249);
            _btnSwitchDomain.ForeColor = Color.FromArgb(15, 23, 42);
            _btnSwitchDomain.FlatStyle = FlatStyle.Flat;
            _btnSwitchDomain.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnSwitchDomain.Font = new Font("Segoe UI Semibold", 9F);
            _btnSwitchDomain.Cursor = Cursors.Hand;
            _btnSwitchDomain.Click += (s, e) => SwitchDomainClick(s, e);
            _toolTip.SetToolTip(_btnSwitchDomain, "Manage saved domain profiles and protected credentials across multiple domains.");

            _btnMasterPassphrase = new Button();
            _btnMasterPassphrase.UseMnemonic = false;
            _btnMasterPassphrase.Text = "Master Passphrase";
            _btnMasterPassphrase.AccessibleName = "Configure Global Master Passphrase";
            _btnMasterPassphrase.Size = new Size(148, 34);
            _btnMasterPassphrase.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnMasterPassphrase.Location = new Point(headerPanel.Width - 486, 16);
            _btnMasterPassphrase.BackColor = Color.FromArgb(241, 245, 249);
            _btnMasterPassphrase.ForeColor = Color.FromArgb(15, 23, 42);
            _btnMasterPassphrase.FlatStyle = FlatStyle.Flat;
            _btnMasterPassphrase.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnMasterPassphrase.Font = new Font("Segoe UI", 8.5F, FontStyle.Bold);
            _btnMasterPassphrase.Cursor = Cursors.Hand;
            _btnMasterPassphrase.Click += (s, e) => MasterPassphraseClick(s, e);
            _toolTip.SetToolTip(_btnMasterPassphrase, "Protect app launch and layer PBKDF2 passphrase derivation onto saved Windows ProtectedData vaults.");

            _btnThemeToggle = new Button();
            _btnThemeToggle.Text = "Dark Mode";
            _btnThemeToggle.Size = new Size(102, 34);
            _btnThemeToggle.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnThemeToggle.Location = new Point(headerPanel.Width - 320, 16);
            _btnThemeToggle.BackColor = Color.FromArgb(241, 245, 249);
            _btnThemeToggle.ForeColor = Color.FromArgb(15, 23, 42);
            _btnThemeToggle.FlatStyle = FlatStyle.Flat;
            _btnThemeToggle.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnThemeToggle.Font = new Font("Segoe UI Semibold", 9F);
            _btnThemeToggle.Cursor = Cursors.Hand;
            _btnThemeToggle.Click += (s, e) => ToggleDarkMode();
            _toolTip.SetToolTip(_btnThemeToggle, "Toggle between Dark Mode and Light Mode for server rooms and low-light environments.");

            _btnQuickRefresh = new Button();
            _btnQuickRefresh.Text = "Refresh Forensics (F5)";
            _btnQuickRefresh.Size = new Size(180, 34);
            _btnQuickRefresh.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnQuickRefresh.Location = new Point(headerPanel.Width - 194, 16);
            _btnQuickRefresh.BackColor = Color.FromArgb(37, 99, 235);
            _btnQuickRefresh.ForeColor = Color.White;
            _btnQuickRefresh.FlatStyle = FlatStyle.Flat;
            _btnQuickRefresh.FlatAppearance.BorderSize = 0;
            _btnQuickRefresh.Font = new Font("Segoe UI Semibold", 9F);
            _btnQuickRefresh.Cursor = Cursors.Hand;
            _btnQuickRefresh.Click += (s, e) => StartRefreshAsync();
            _toolTip.SetToolTip(_btnQuickRefresh, "Execute full Active Directory forensic query and refresh all panels (F5).");

            _headerPanel = headerPanel;
            _lblTitle = lblTitle;

            headerPanel.Controls.Add(lblTitle);
            headerPanel.Controls.Add(_btnUpdate);
            headerPanel.Controls.Add(_btnGitHub);
            headerPanel.Controls.Add(_btnSwitchDomain);
            headerPanel.Controls.Add(_btnMasterPassphrase);
            headerPanel.Controls.Add(_btnThemeToggle);
            headerPanel.Controls.Add(_btnQuickRefresh);
            mainLayout.Controls.Add(headerPanel, 0, 0);

            // -------------------------------------------------------------
            // 3-Column Working Area (Matches User's Original Architecture)
            // Column 1: 32% (Accounts), Column 2: 32% (Caller Computers), Column 3: 36% (Sessions)
            // -------------------------------------------------------------
            TableLayoutPanel workLayout = new TableLayoutPanel();
            workLayout.Dock = DockStyle.Fill;
            workLayout.ColumnCount = 3;
            workLayout.RowCount = 1;
            workLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 32F));
            workLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 32F));
            workLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 36F));
            workLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            workLayout.Padding = new Padding(0, 6, 0, 6);
            mainLayout.Controls.Add(workLayout, 0, 1);

            // =============================================================
            // COLUMN 1: ACCOUNT LOCKOUT HISTORY
            // =============================================================
            GroupBox grpAccounts = new GroupBox();
            grpAccounts.Text = " Account Lockout History ";
            grpAccounts.Dock = DockStyle.Fill;
            grpAccounts.Font = new Font("Segoe UI Semibold", 9.5F);
            grpAccounts.BackColor = Color.White;
            grpAccounts.Padding = new Padding(8);

            _rtbRegularFont = GetMonospaceFont(9F);
            _rtbBoldFont = new Font(_rtbRegularFont, FontStyle.Bold);
            _listBoldFont = new Font("Segoe UI", 9.5F, FontStyle.Bold);

            TableLayoutPanel col1Layout = new TableLayoutPanel();
            col1Layout.Dock = DockStyle.Fill;
            col1Layout.ColumnCount = 1;
            col1Layout.RowCount = 7;
            col1Layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 34F)); // Filter & Scan Window Row
            col1Layout.RowStyles.Add(new RowStyle(SizeType.Percent, 22F));  // Currently Locked List
            col1Layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 40F)); // Unlock Button
            col1Layout.RowStyles.Add(new RowStyle(SizeType.Percent, 20F));  // Previously Locked List
            col1Layout.RowStyles.Add(new RowStyle(SizeType.Percent, 58F));  // Account Details
            col1Layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 40F)); // Reset Password Button
            col1Layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42F)); // Bottom Action Buttons
            col1Layout.Padding = new Padding(4);

            // 0. Quick Search Filter & Scan Window Selector
            TableLayoutPanel filterRow = new TableLayoutPanel();
            filterRow.Dock = DockStyle.Fill;
            filterRow.ColumnCount = 4;
            filterRow.RowCount = 1;
            filterRow.Margin = new Padding(0, 0, 0, 2);
            filterRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 46F));
            filterRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            filterRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 70F));
            filterRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 96F));
            filterRow.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            Label lblFilter = new Label();
            lblFilter.Text = "Filter:";
            lblFilter.Dock = DockStyle.Fill;
            lblFilter.TextAlign = ContentAlignment.MiddleLeft;
            lblFilter.Font = new Font("Segoe UI", 8.5F);
            lblFilter.ForeColor = Color.FromArgb(71, 85, 105);

            _txtAccountFilter = new TextBox();
            _txtAccountFilter.Dock = DockStyle.Fill;
            _txtAccountFilter.Font = new Font("Segoe UI", 9F);
            _txtAccountFilter.Margin = new Padding(0, 3, 6, 3);
            _txtAccountFilter.TextChanged += (s, e) => PopulateAccountLists(_selectedUser != null ? _selectedUser.SamAccountName : null);
            _toolTip.SetToolTip(_txtAccountFilter, "Filter accounts by username, display name, or caller computer.");

            Label lblWindow = new Label();
            lblWindow.Text = "Window:";
            lblWindow.Dock = DockStyle.Fill;
            lblWindow.TextAlign = ContentAlignment.MiddleRight;
            lblWindow.Font = new Font("Segoe UI", 8.5F);
            lblWindow.ForeColor = Color.FromArgb(71, 85, 105);
            lblWindow.Padding = new Padding(0, 0, 2, 0);

            _cboScanWindow = new ComboBox();
            _cboScanWindow.Dock = DockStyle.Fill;
            _cboScanWindow.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboScanWindow.Font = new Font("Segoe UI", 8.5F);
            _cboScanWindow.Margin = new Padding(0, 3, 0, 3);
            _cboScanWindow.Items.AddRange(new object[] { "24 Hours", "7 Days", "30 Days", "90 Days" });
            _suppressScanWindowChange = true;
            _cboScanWindow.SelectedIndex = 1; // Default 7 Days
            _suppressScanWindowChange = false;
            _cboScanWindow.SelectedIndexChanged += (s, e) =>
            {
                if (_suppressScanWindowChange) return;
                switch (_cboScanWindow.SelectedIndex)
                {
                    case 0: _scanWindowDays = 1; break;
                    case 1: _scanWindowDays = 7; break;
                    case 2: _scanWindowDays = 30; break;
                    default: _scanWindowDays = 90; break;
                }
                StartRefreshAsync();
            };
            _toolTip.SetToolTip(_cboScanWindow, "Event log lookback window for Domain Controller scans (default: 7 Days).");

            filterRow.Controls.Add(lblFilter, 0, 0);
            filterRow.Controls.Add(_txtAccountFilter, 1, 0);
            filterRow.Controls.Add(lblWindow, 2, 0);
            filterRow.Controls.Add(_cboScanWindow, 3, 0);
            col1Layout.Controls.Add(filterRow, 0, 0);

            // 1. Currently Locked Out List
            GroupBox grpCurrent = new GroupBox();
            grpCurrent.Text = "Currently Locked Out - Active Users Only";
            grpCurrent.Dock = DockStyle.Fill;
            grpCurrent.Font = new Font("Segoe UI", 9F);
            _lstCurrentAccounts = new ListBox();
            _lstCurrentAccounts.Dock = DockStyle.Fill;
            _lstCurrentAccounts.Font = new Font("Segoe UI", 9.5F);
            _lstCurrentAccounts.IntegralHeight = false;
            _lstCurrentAccounts.SelectedIndexChanged += AccountSelectionChanged;
            grpCurrent.Controls.Add(_lstCurrentAccounts);
            col1Layout.Controls.Add(grpCurrent, 0, 1);

            // 2. Unlock Button
            _btnUnlock = new Button();
            _btnUnlock.Text = "UNLOCK SELECTED USER";
            _btnUnlock.Dock = DockStyle.Fill;
            _btnUnlock.BackColor = Color.FromArgb(220, 252, 231); // emerald-100
            _btnUnlock.ForeColor = Color.FromArgb(22, 101, 52);   // emerald-800
            _btnUnlock.FlatStyle = FlatStyle.Flat;
            _btnUnlock.FlatAppearance.BorderColor = Color.FromArgb(134, 239, 172);
            _btnUnlock.Font = new Font("Segoe UI", 9.5F, FontStyle.Bold);
            _btnUnlock.Enabled = false;
            _btnUnlock.Cursor = Cursors.Hand;
            _btnUnlock.Click += UnlockAccountClick;
            col1Layout.Controls.Add(_btnUnlock, 0, 2);

            // 3. Previously Locked Out List
            GroupBox grpHistorical = new GroupBox();
            grpHistorical.Text = "Previously Locked Out - Selectable for Investigation";
            grpHistorical.Dock = DockStyle.Fill;
            grpHistorical.Font = new Font("Segoe UI", 9F);
            _lstHistoricalAccounts = new ListBox();
            _lstHistoricalAccounts.Dock = DockStyle.Fill;
            _lstHistoricalAccounts.Font = new Font("Segoe UI", 9F);
            _lstHistoricalAccounts.IntegralHeight = false;
            _lstHistoricalAccounts.SelectedIndexChanged += AccountSelectionChanged;
            grpHistorical.Controls.Add(_lstHistoricalAccounts);
            col1Layout.Controls.Add(grpHistorical, 0, 3);

            // 4. Account Details Text
            GroupBox grpAccDetails = new GroupBox();
            grpAccDetails.Text = "Account Details & Root Cause Forensics";
            grpAccDetails.Dock = DockStyle.Fill;
            grpAccDetails.Font = new Font("Segoe UI", 9F);
            _rtbAccountDetails = new RichTextBox();
            _rtbAccountDetails.Dock = DockStyle.Fill;
            _rtbAccountDetails.ReadOnly = true;
            _rtbAccountDetails.BackColor = Color.FromArgb(250, 251, 253);
            _rtbAccountDetails.Font = _rtbRegularFont;
            _rtbAccountDetails.ScrollBars = RichTextBoxScrollBars.Both;
            _rtbAccountDetails.WordWrap = false;
            _rtbAccountDetails.Text = "Select an account to view Active Directory attributes, lockout evidence, and root cause diagnosis.";
            grpAccDetails.Controls.Add(_rtbAccountDetails);
            col1Layout.Controls.Add(grpAccDetails, 0, 4);

            // 5. Reset Password Button
            _btnResetPassword = new Button();
            _btnResetPassword.Text = "RESET USER PASSWORD";
            _btnResetPassword.Dock = DockStyle.Fill;
            _btnResetPassword.BackColor = Color.FromArgb(241, 245, 249);
            _btnResetPassword.ForeColor = Color.FromArgb(15, 23, 42);
            _btnResetPassword.FlatStyle = FlatStyle.Flat;
            _btnResetPassword.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnResetPassword.Font = new Font("Segoe UI Semibold", 9F);
            _btnResetPassword.Enabled = false;
            _btnResetPassword.Cursor = Cursors.Hand;
            _btnResetPassword.Click += ResetPasswordClick;
            col1Layout.Controls.Add(_btnResetPassword, 0, 5);

            // 6. Action buttons (Copy Account, Copy Ticket, Refresh)
            FlowLayoutPanel accBtnLayout = new FlowLayoutPanel();
            accBtnLayout.Dock = DockStyle.Fill;
            accBtnLayout.FlowDirection = FlowDirection.LeftToRight;
            accBtnLayout.WrapContents = false;

            _btnCopyAccount = new Button();
            _btnCopyAccount.Text = "Copy Account Details";
            _btnCopyAccount.Size = new Size(150, 34);
            _btnCopyAccount.BackColor = Color.FromArgb(248, 250, 252);
            _btnCopyAccount.FlatStyle = FlatStyle.Flat;
            _btnCopyAccount.FlatAppearance.BorderColor = Color.FromArgb(220, 227, 236);
            _btnCopyAccount.Font = new Font("Segoe UI", 8.5F);
            _btnCopyAccount.Cursor = Cursors.Hand;
            _btnCopyAccount.Click += (s, e) => CopyToClipboard(_rtbAccountDetails.Text, "Account details copied to clipboard.");

            _btnCopyTicket = new Button();
            _btnCopyTicket.Text = "Copy Full Ticket";
            _btnCopyTicket.Size = new Size(130, 34);
            _btnCopyTicket.BackColor = Color.FromArgb(248, 250, 252);
            _btnCopyTicket.FlatStyle = FlatStyle.Flat;
            _btnCopyTicket.FlatAppearance.BorderColor = Color.FromArgb(220, 227, 236);
            _btnCopyTicket.Font = new Font("Segoe UI", 8.5F);
            _btnCopyTicket.Cursor = Cursors.Hand;
            _btnCopyTicket.Click += (s, e) => CopyFullTicket();

            _btnRefreshLockouts = new Button();
            _btnRefreshLockouts.Text = "Refresh Forensic Data";
            _btnRefreshLockouts.Size = new Size(160, 34);
            _btnRefreshLockouts.BackColor = Color.FromArgb(37, 99, 235);
            _btnRefreshLockouts.ForeColor = Color.White;
            _btnRefreshLockouts.FlatStyle = FlatStyle.Flat;
            _btnRefreshLockouts.FlatAppearance.BorderSize = 0;
            _btnRefreshLockouts.Font = new Font("Segoe UI Semibold", 8.5F);
            _btnRefreshLockouts.Cursor = Cursors.Hand;
            _btnRefreshLockouts.Click += (s, e) => StartRefreshAsync();
            _toolTip.SetToolTip(_btnRefreshLockouts, "Queries Active Directory for currently locked accounts and scans Domain Controller Security logs for Event 4740 forensic records.");

            accBtnLayout.Controls.Add(_btnCopyAccount);
            accBtnLayout.Controls.Add(_btnCopyTicket);
            accBtnLayout.Controls.Add(_btnRefreshLockouts);
            col1Layout.Controls.Add(accBtnLayout, 0, 6);

            grpAccounts.Controls.Add(col1Layout);
            workLayout.Controls.Add(grpAccounts, 0, 0);

            // =============================================================
            // COLUMN 2: CALLER COMPUTERS & NOTABLE CLIENT IPS
            // =============================================================
            GroupBox grpComputers = new GroupBox();
            grpComputers.Text = " Caller Computers & Notable IPs ";
            grpComputers.Dock = DockStyle.Fill;
            grpComputers.Font = new Font("Segoe UI Semibold", 9.5F);
            grpComputers.BackColor = Color.White;
            grpComputers.Padding = new Padding(8);

            TableLayoutPanel col2Layout = new TableLayoutPanel();
            col2Layout.Dock = DockStyle.Fill;
            col2Layout.ColumnCount = 1;
            col2Layout.RowCount = 5;
            col2Layout.RowStyles.Add(new RowStyle(SizeType.Percent, 22F)); // Caller Computers (Workstations)
            col2Layout.RowStyles.Add(new RowStyle(SizeType.Percent, 22F)); // Notable IPs
            col2Layout.RowStyles.Add(new RowStyle(SizeType.Percent, 56F)); // Computer Details & AD Record
            col2Layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42F)); // Actions (Refresh, Copy)
            col2Layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42F)); // Reboot Button
            col2Layout.Padding = new Padding(4);

            // 1. Caller Computers ListBox
            GroupBox grpCallerComps = new GroupBox();
            grpCallerComps.Text = "Caller Computers (Workstations / Servers)";
            grpCallerComps.Dock = DockStyle.Fill;
            grpCallerComps.Font = new Font("Segoe UI Semibold", 8.5F);
            _lstCallerComputers = new ListBox();
            _lstCallerComputers.Dock = DockStyle.Fill;
            _lstCallerComputers.Font = new Font("Segoe UI", 9.5F);
            _lstCallerComputers.IntegralHeight = false;
            _lstCallerComputers.HorizontalScrollbar = true;
            _lstCallerComputers.SelectedIndexChanged += CallerSelectionChanged;
            grpCallerComps.Controls.Add(_lstCallerComputers);
            col2Layout.Controls.Add(grpCallerComps, 0, 0);

            // 2. Notable IPs ListBox
            GroupBox grpNotableIPs = new GroupBox();
            grpNotableIPs.Text = "Notable Client IPs (Event Log Source IPs)";
            grpNotableIPs.Dock = DockStyle.Fill;
            grpNotableIPs.Font = new Font("Segoe UI Semibold", 8.5F);
            _lstNotableIPs = new ListBox();
            _lstNotableIPs.Dock = DockStyle.Fill;
            _lstNotableIPs.Font = new Font("Segoe UI", 9.5F);
            _lstNotableIPs.IntegralHeight = false;
            _lstNotableIPs.HorizontalScrollbar = true;
            _lstNotableIPs.SelectedIndexChanged += NotableIpSelectionChanged;
            grpNotableIPs.Controls.Add(_lstNotableIPs);
            col2Layout.Controls.Add(grpNotableIPs, 0, 1);

            // 3. Computer Details
            GroupBox grpCompDetails = new GroupBox();
            grpCompDetails.Text = "Target Details & DNS / AD Record";
            grpCompDetails.Dock = DockStyle.Fill;
            grpCompDetails.Font = new Font("Segoe UI", 9F);
            _rtbComputerDetails = new RichTextBox();
            _rtbComputerDetails.Dock = DockStyle.Fill;
            _rtbComputerDetails.ReadOnly = true;
            _rtbComputerDetails.BackColor = Color.FromArgb(250, 251, 253);
            _rtbComputerDetails.Font = _rtbRegularFont;
            _rtbComputerDetails.ScrollBars = RichTextBoxScrollBars.Both;
            _rtbComputerDetails.WordWrap = false;
            _rtbComputerDetails.Text = "Select a caller computer or notable IP above to inspect its Active Directory record and network status.";
            grpCompDetails.Controls.Add(_rtbComputerDetails);
            col2Layout.Controls.Add(grpCompDetails, 0, 2);

            // 4. Computer Action buttons
            FlowLayoutPanel compBtnLayout = new FlowLayoutPanel();
            compBtnLayout.Dock = DockStyle.Fill;
            compBtnLayout.FlowDirection = FlowDirection.LeftToRight;
            compBtnLayout.WrapContents = false;

            _btnRefreshComputer = new Button();
            _btnRefreshComputer.Text = "Refresh Computer";
            _btnRefreshComputer.Size = new Size(150, 34);
            _btnRefreshComputer.BackColor = Color.FromArgb(248, 250, 252);
            _btnRefreshComputer.FlatStyle = FlatStyle.Flat;
            _btnRefreshComputer.FlatAppearance.BorderColor = Color.FromArgb(220, 227, 236);
            _btnRefreshComputer.Font = new Font("Segoe UI", 8.5F);
            _btnRefreshComputer.Cursor = Cursors.Hand;
            _btnRefreshComputer.Click += (s, e) =>
            {
                if (_lstCallerComputers.SelectedItem != null)
                    CallerSelectionChanged(null, null);
                else if (_lstNotableIPs.SelectedItem != null)
                    NotableIpSelectionChanged(null, null);
            };

            _btnCopyComputer = new Button();
            _btnCopyComputer.Text = "Copy Computer Details";
            _btnCopyComputer.Size = new Size(160, 34);
            _btnCopyComputer.BackColor = Color.FromArgb(248, 250, 252);
            _btnCopyComputer.FlatStyle = FlatStyle.Flat;
            _btnCopyComputer.FlatAppearance.BorderColor = Color.FromArgb(220, 227, 236);
            _btnCopyComputer.Font = new Font("Segoe UI", 8.5F);
            _btnCopyComputer.Cursor = Cursors.Hand;
            _btnCopyComputer.Click += (s, e) => CopyToClipboard(_rtbComputerDetails.Text, "Computer details copied to clipboard.");

            compBtnLayout.Controls.Add(_btnRefreshComputer);
            compBtnLayout.Controls.Add(_btnCopyComputer);
            col2Layout.Controls.Add(compBtnLayout, 0, 3);

            // 5. Remote Reboot Button
            _btnRebootComputer = new Button();
            _btnRebootComputer.Text = "REBOOT SELECTED COMPUTER";
            _btnRebootComputer.Dock = DockStyle.Fill;
            _btnRebootComputer.BackColor = Color.FromArgb(225, 29, 72); // rose-600
            _btnRebootComputer.ForeColor = Color.White;
            _btnRebootComputer.FlatStyle = FlatStyle.Flat;
            _btnRebootComputer.FlatAppearance.BorderSize = 0;
            _btnRebootComputer.Font = new Font("Segoe UI", 9.5F, FontStyle.Bold);
            _btnRebootComputer.Enabled = false;
            _btnRebootComputer.Cursor = Cursors.Hand;
            _btnRebootComputer.Click += RebootComputerClick;
            col2Layout.Controls.Add(_btnRebootComputer, 0, 4);

            grpComputers.Controls.Add(col2Layout);
            workLayout.Controls.Add(grpComputers, 1, 0);

            // =============================================================
            // COLUMN 3: CURRENT SESSIONS (QUSER)
            // =============================================================
            GroupBox grpSessions = new GroupBox();
            grpSessions.Text = " Current Sessions on Selected Computer (QUSER) ";
            grpSessions.Dock = DockStyle.Fill;
            grpSessions.Font = new Font("Segoe UI Semibold", 9.5F);
            grpSessions.BackColor = Color.White;
            grpSessions.Padding = new Padding(8);

            TableLayoutPanel col3Layout = new TableLayoutPanel();
            col3Layout.Dock = DockStyle.Fill;
            col3Layout.ColumnCount = 1;
            col3Layout.RowCount = 3;
            col3Layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F)); // ListView
            col3Layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 46F));  // Buttons
            col3Layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 46F));  // Explanatory Help Label
            col3Layout.Padding = new Padding(4);

            _lvSessions = new ListView();
            _lvSessions.Dock = DockStyle.Fill;
            _lvSessions.View = View.Details;
            _lvSessions.FullRowSelect = true;
            _lvSessions.GridLines = true;
            _lvSessions.MultiSelect = false;
            _lvSessions.HideSelection = false;
            _lvSessions.ShowItemToolTips = true;
            _lvSessions.Font = new Font("Segoe UI", 9.5F);
            _lvSessions.Columns.Add("User", 150);
            _lvSessions.Columns.Add("ID", 50);
            _lvSessions.Columns.Add("State", 80);
            _lvSessions.Columns.Add("Idle", 80);
            _lvSessions.Columns.Add("Logon Time", 160);
            _lvSessions.Columns.Add("Target", 80);
            _lvSessions.SelectedIndexChanged += SessionSelectionChanged;
            col3Layout.Controls.Add(_lvSessions, 0, 0);

            FlowLayoutPanel sessBtnLayout = new FlowLayoutPanel();
            sessBtnLayout.Dock = DockStyle.Fill;
            sessBtnLayout.FlowDirection = FlowDirection.LeftToRight;
            sessBtnLayout.WrapContents = false;

            _btnRefreshSessions = new Button();
            _btnRefreshSessions.Text = "Refresh Sessions";
            _btnRefreshSessions.Size = new Size(150, 36);
            _btnRefreshSessions.BackColor = Color.FromArgb(248, 250, 252);
            _btnRefreshSessions.FlatStyle = FlatStyle.Flat;
            _btnRefreshSessions.FlatAppearance.BorderColor = Color.FromArgb(220, 227, 236);
            _btnRefreshSessions.Font = new Font("Segoe UI Semibold", 9F);
            _btnRefreshSessions.Cursor = Cursors.Hand;
            _btnRefreshSessions.Click += (s, e) => QueryQUserAsync(_selectedComputer);

            _btnLogoffUser = new Button();
            _btnLogoffUser.Text = "LOG OFF TARGET USER";
            _btnLogoffUser.Size = new Size(185, 36);
            _btnLogoffUser.BackColor = Color.FromArgb(185, 28, 28); // red-700
            _btnLogoffUser.ForeColor = Color.White;
            _btnLogoffUser.FlatStyle = FlatStyle.Flat;
            _btnLogoffUser.FlatAppearance.BorderSize = 0;
            _btnLogoffUser.Font = new Font("Segoe UI", 9F, FontStyle.Bold);
            _btnLogoffUser.Enabled = false;
            _btnLogoffUser.Cursor = Cursors.Hand;
            _btnLogoffUser.Click += LogoffUserClick;

            sessBtnLayout.Controls.Add(_btnRefreshSessions);
            sessBtnLayout.Controls.Add(_btnLogoffUser);
            col3Layout.Controls.Add(sessBtnLayout, 0, 1);

            Label lblSessionHelp = new Label();
            lblSessionHelp.Dock = DockStyle.Fill;
            lblSessionHelp.Text = "Shows active and disconnected sessions reported on the selected computer. Target user sessions are highlighted; select any session to log off.";
            lblSessionHelp.Font = new Font("Segoe UI", 8.5F);
            lblSessionHelp.ForeColor = Color.FromArgb(100, 116, 139);
            lblSessionHelp.TextAlign = ContentAlignment.MiddleLeft;
            col3Layout.Controls.Add(lblSessionHelp, 0, 2);

            grpSessions.Controls.Add(col3Layout);
            workLayout.Controls.Add(grpSessions, 2, 0);

            // =============================================================
            // BOTTOM STATUS STRIP
            // =============================================================
            StatusStrip statusStrip = new StatusStrip();
            _statusStrip = statusStrip;
            statusStrip.Dock = DockStyle.Fill;
            statusStrip.BackColor = Color.FromArgb(232, 238, 246);
            statusStrip.Font = new Font("Segoe UI", 9F);

            _statusLabel = new ToolStripStatusLabel();
            _statusLabel.Spring = true;
            _statusLabel.TextAlign = ContentAlignment.MiddleLeft;
            _statusLabel.Text = "Ready. Discovered accounts will load automatically.";

            _progressBar = new ToolStripProgressBar();
            _progressBar.Size = new Size(140, 16);
            _progressBar.Style = ProgressBarStyle.Marquee;
            _progressBar.Visible = false;

            _countsLabel = new ToolStripStatusLabel();
            _countsLabel.Text = "Locked: 0  |  Historical: 0";
            _countsLabel.ForeColor = Color.FromArgb(30, 41, 59);

            _domainInfoLabel = new ToolStripStatusLabel();
            _domainInfoLabel.Text = "Domain: Detecting...";
            _domainInfoLabel.ForeColor = Color.FromArgb(71, 85, 105);

            _authModeLabel = new ToolStripStatusLabel();
            _authModeLabel.Text = "[Integrated Auth]";
            _authModeLabel.ForeColor = Color.FromArgb(37, 99, 235);

            _versionLabel = new ToolStripStatusLabel();
            _versionLabel.Text = "v" + APP_VERSION;
            _versionLabel.Font = new Font("Segoe UI Semibold", 9F);
            _versionLabel.ForeColor = Color.FromArgb(100, 116, 139);

            statusStrip.Items.Add(_statusLabel);
            statusStrip.Items.Add(_progressBar);
            statusStrip.Items.Add(_countsLabel);
            statusStrip.Items.Add(_domainInfoLabel);
            statusStrip.Items.Add(_authModeLabel);
            statusStrip.Items.Add(_versionLabel);
            mainLayout.Controls.Add(statusStrip, 0, 2);

            this.Shown += (s, e) => OnFormShownStartup();
            this.FormClosing += (s, e) =>
            {
                _customPassword = null;
                _sessionMasterPassphrase = "";
            };
        }

        // -------------------------------------------------------------
        // HEADER ICON PAINTING & STATUS BADGES
        // -------------------------------------------------------------
        private void PaintGitHubOctocat(Control sender, PaintEventArgs e)
        {
            if (sender == null || e == null) return;
            try
            {
                Graphics g = e.Graphics;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                float w = (float)sender.ClientSize.Width;
                float h = (float)sender.ClientSize.Height;
                float iconSz = Math.Max(14.0F, Math.Min(w, h) * 0.62F);
                float ox = (w - iconSz) / 2.0F;
                float oy = (h - iconSz) / 2.0F;
                float k = iconSz / 24.0F;

                using (GraphicsPath path = new GraphicsPath(FillMode.Alternate))
                {
                    path.AddEllipse(ox + 0.5F * k, oy + 0.5F * k, 23.0F * k, 23.0F * k);

                    using (GraphicsPath cat = new GraphicsPath())
                    {
                        cat.StartFigure();
                        cat.AddLine(ox + 14.3F * k, oy + 23.3F * k, ox + 14.3F * k, oy + 19.6F * k);
                        cat.AddBezier(ox + 14.3F * k, oy + 19.6F * k, ox + 14.3F * k, oy + 18.2F * k, ox + 13.7F * k, oy + 17.5F * k, ox + 13.5F * k, oy + 17.2F * k);
                        cat.AddBezier(ox + 13.5F * k, oy + 17.2F * k, ox + 16.7F * k, oy + 16.8F * k, ox + 19.3F * k, oy + 15.6F * k, ox + 19.3F * k, oy + 11.4F * k);
                        cat.AddBezier(ox + 19.3F * k, oy + 11.4F * k, ox + 19.3F * k, oy + 10.1F * k, ox + 18.8F * k, oy + 9.0F * k, ox + 18.1F * k, oy + 8.2F * k);
                        cat.AddBezier(ox + 18.1F * k, oy + 8.2F * k, ox + 18.2F * k, oy + 7.9F * k, ox + 18.6F * k, oy + 6.6F * k, ox + 18.0F * k, oy + 5.0F * k);
                        cat.AddBezier(ox + 18.0F * k, oy + 5.0F * k, ox + 18.0F * k, oy + 5.0F * k, ox + 17.0F * k, oy + 4.7F * k, ox + 14.7F * k, oy + 6.2F * k);
                        cat.AddBezier(ox + 14.7F * k, oy + 6.2F * k, ox + 13.8F * k, oy + 5.95F * k, ox + 12.9F * k, oy + 5.83F * k, ox + 12.0F * k, oy + 5.83F * k);
                        cat.AddBezier(ox + 12.0F * k, oy + 5.83F * k, ox + 11.1F * k, oy + 5.83F * k, ox + 10.2F * k, oy + 5.95F * k, ox + 9.3F * k, oy + 6.2F * k);
                        cat.AddBezier(ox + 9.3F * k, oy + 6.2F * k, ox + 7.0F * k, oy + 4.7F * k, ox + 6.0F * k, oy + 5.0F * k, ox + 6.0F * k, oy + 5.0F * k);
                        cat.AddBezier(ox + 6.0F * k, oy + 5.0F * k, ox + 5.4F * k, oy + 6.6F * k, ox + 5.8F * k, oy + 7.9F * k, ox + 5.9F * k, oy + 8.2F * k);
                        cat.AddBezier(ox + 5.9F * k, oy + 8.2F * k, ox + 5.2F * k, oy + 9.0F * k, ox + 4.7F * k, oy + 10.1F * k, ox + 4.7F * k, oy + 11.4F * k);
                        cat.AddBezier(ox + 4.7F * k, oy + 11.4F * k, ox + 4.7F * k, oy + 15.6F * k, ox + 7.3F * k, oy + 16.8F * k, ox + 10.5F * k, oy + 17.2F * k);
                        cat.AddBezier(ox + 10.5F * k, oy + 17.2F * k, ox + 10.2F * k, oy + 17.45F * k, ox + 9.95F * k, oy + 17.9F * k, ox + 9.85F * k, oy + 18.6F * k);
                        cat.AddBezier(ox + 9.85F * k, oy + 18.6F * k, ox + 8.6F * k, oy + 19.15F * k, ox + 7.1F * k, oy + 18.7F * k, ox + 6.45F * k, oy + 17.5F * k);
                        cat.AddBezier(ox + 6.45F * k, oy + 17.5F * k, ox + 6.1F * k, oy + 16.95F * k, ox + 5.3F * k, oy + 16.7F * k, ox + 4.95F * k, oy + 16.75F * k);
                        cat.AddBezier(ox + 4.95F * k, oy + 16.75F * k, ox + 4.75F * k, oy + 16.85F * k, ox + 5.2F * k, oy + 17.25F * k, ox + 5.5F * k, oy + 17.5F * k);
                        cat.AddBezier(ox + 5.5F * k, oy + 17.5F * k, ox + 6.1F * k, oy + 18.0F * k, ox + 6.45F * k, oy + 18.95F * k, ox + 7.3F * k, oy + 19.55F * k);
                        cat.AddBezier(ox + 7.3F * k, oy + 19.55F * k, ox + 8.2F * k, oy + 20.15F * k, ox + 9.2F * k, oy + 20.0F * k, ox + 9.7F * k, oy + 19.85F * k);
                        cat.AddLine(ox + 9.7F * k, oy + 19.85F * k, ox + 9.7F * k, oy + 23.3F * k);
                        cat.CloseFigure();
                        path.AddPath(cat, false);
                    }

                    using (SolidBrush brush = new SolidBrush(sender.ForeColor))
                    {
                        g.FillPath(brush, path);
                    }
                }
            }
            catch { }
        }

        private void UpdateHeaderUpdateButtonState(bool updateAvailable, string latestVer, string detailNote)
        {
            _startupUpdateAvailable = updateAvailable;
            if (!string.IsNullOrEmpty(latestVer)) _startupLatestVersion = latestVer;
            if (_btnUpdate == null || _btnUpdate.IsDisposed) return;

            if (updateAvailable)
            {
                _btnUpdate.Text = "Update Available";
                _btnUpdate.AccessibleName = string.Format("Update Available (v{0})", _startupLatestVersion);
                _btnUpdate.BackColor = _isDarkMode ? Color.FromArgb(69, 26, 3) : Color.FromArgb(254, 243, 199);
                _btnUpdate.ForeColor = _isDarkMode ? Color.FromArgb(251, 191, 36) : Color.FromArgb(180, 83, 9);
                _btnUpdate.FlatAppearance.BorderColor = _isDarkMode ? Color.FromArgb(180, 83, 9) : Color.FromArgb(245, 158, 11);
                if (_toolTip != null)
                {
                    _toolTip.SetToolTip(_btnUpdate, string.Format("Update Available: v{0} (Installed: v{1}) - Click to update & view changelog.", _startupLatestVersion, APP_VERSION));
                }
            }
            else
            {
                _btnUpdate.Text = "v" + APP_VERSION;
                _btnUpdate.AccessibleName = string.Format("Installed Version v{0} - Check for Updates", APP_VERSION);
                _btnUpdate.BackColor = _isDarkMode ? Color.FromArgb(30, 41, 59) : Color.FromArgb(226, 232, 240);
                _btnUpdate.ForeColor = _isDarkMode ? Color.FromArgb(56, 189, 248) : Color.FromArgb(2, 132, 199);
                _btnUpdate.FlatAppearance.BorderColor = _isDarkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(148, 163, 184);
                if (_toolTip != null)
                {
                    string tip = string.IsNullOrEmpty(detailNote)
                        ? string.Format("Up to date: v{0} - Click to open updater & changelog.", APP_VERSION)
                        : detailNote;
                    _toolTip.SetToolTip(_btnUpdate, tip);
                }
            }
            _btnUpdate.Invalidate();
        }

        private void UpdateHeaderMasterPassphraseButtonState()
        {
            if (_btnMasterPassphrase == null || _btnMasterPassphrase.IsDisposed) return;
            MasterVaultMeta mv = DomainProfileManager.GetMasterVaultMeta();
            if (mv.Enabled)
            {
                _btnMasterPassphrase.Text = "Passphrase: ON";
                _btnMasterPassphrase.BackColor = _isDarkMode ? Color.FromArgb(6, 78, 59) : Color.FromArgb(220, 252, 231);
                _btnMasterPassphrase.ForeColor = _isDarkMode ? Color.FromArgb(110, 231, 183) : Color.FromArgb(21, 128, 61);
                _btnMasterPassphrase.FlatAppearance.BorderColor = _isDarkMode ? Color.FromArgb(16, 185, 129) : Color.FromArgb(74, 222, 128);
                if (_toolTip != null)
                {
                    _toolTip.SetToolTip(_btnMasterPassphrase, "Master Passphrase ENABLED (PBKDF2 + Windows ProtectedData). Click to manage or remove.");
                }
            }
            else
            {
                _btnMasterPassphrase.Text = "Master Passphrase";
                _btnMasterPassphrase.BackColor = _isDarkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
                _btnMasterPassphrase.ForeColor = _isDarkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
                _btnMasterPassphrase.FlatAppearance.BorderColor = _isDarkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);
                if (_toolTip != null)
                {
                    _toolTip.SetToolTip(_btnMasterPassphrase, "Master Passphrase NOT configured (Windows User Protection only). Click to set a launch passphrase.");
                }
            }
        }

        // -------------------------------------------------------------
        // DARK MODE THEME TOGGLE & CONTROL STYLING
        // Reduces eye strain for admins working in server rooms & dark offices
        // -------------------------------------------------------------
        private void ToggleDarkMode()
        {
            _isDarkMode = !_isDarkMode;
            ApplyTheme(_isDarkMode);
            SaveSettings(_savedDomain, _savedUsername, _savedGitHubRepo);
        }

        private void ApplyTheme(bool dark)
        {
            if (_btnThemeToggle != null)
            {
                _btnThemeToggle.Text = dark ? "Light Mode" : "Dark Mode";
            }

            Color bg = dark ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color surface = dark ? Color.FromArgb(30, 41, 59) : Color.White;
            Color textPrimary = dark ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = dark ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color inputBg = dark ? Color.FromArgb(15, 23, 42) : Color.White;
            Color btnBg = dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(248, 250, 252);
            Color btnBorder = dark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(220, 227, 236);

            this.BackColor = bg;
            ApplyThemeRecursive(this, dark, bg, surface, textPrimary, textSecondary, inputBg, btnBg, btnBorder);

            // Re-apply explicit custom colors for header special buttons after recursive pass
            if (_btnGitHub != null)
            {
                _btnGitHub.BackColor = dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
                _btnGitHub.ForeColor = dark ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
                _btnGitHub.FlatAppearance.BorderColor = dark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);
                _btnGitHub.Invalidate();
            }
            UpdateHeaderUpdateButtonState(_startupUpdateAvailable, _startupLatestVersion, null);
            UpdateHeaderMasterPassphraseButtonState();

            if (_btnSwitchDomain != null)
            {
                _btnSwitchDomain.BackColor = dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
                _btnSwitchDomain.ForeColor = dark ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
                _btnSwitchDomain.FlatAppearance.BorderColor = dark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);
            }

            if (_statusStrip != null)
            {
                _statusStrip.BackColor = dark ? Color.FromArgb(15, 23, 42) : Color.FromArgb(232, 238, 246);
            }
            if (_statusLabel != null) _statusLabel.ForeColor = textSecondary;
            if (_countsLabel != null) _countsLabel.ForeColor = textPrimary;
            if (_domainInfoLabel != null) _domainInfoLabel.ForeColor = textSecondary;
            if (_authModeLabel != null)
            {
                _authModeLabel.ForeColor = _useCustomCredentials
                    ? (dark ? Color.FromArgb(74, 222, 128) : Color.FromArgb(22, 163, 74))
                    : (dark ? Color.FromArgb(96, 165, 250) : Color.FromArgb(37, 99, 235));
            }
            if (_versionLabel != null) _versionLabel.ForeColor = textSecondary;

            if (_rtbAccountDetails != null && !string.IsNullOrEmpty(_rtbAccountDetails.Text))
            {
                HighlightRichText(_rtbAccountDetails, dark);
            }
            if (_rtbComputerDetails != null && !string.IsNullOrEmpty(_rtbComputerDetails.Text))
            {
                HighlightRichText(_rtbComputerDetails, dark);
            }
        }

        private void ApplyThemeRecursive(Control parent, bool dark, Color bg, Color surface, Color textPrimary, Color textSecondary, Color inputBg, Color btnBg, Color btnBorder)
        {
            if (parent == null) return;

            foreach (Control ctrl in parent.Controls)
            {
                if (ctrl is GroupBox)
                {
                    ctrl.BackColor = surface;
                    ctrl.ForeColor = textPrimary;
                }
                else if (ctrl is ListBox || ctrl is RichTextBox || ctrl is TextBox || ctrl is ComboBox)
                {
                    ctrl.BackColor = inputBg;
                    ctrl.ForeColor = textPrimary;
                }
                else if (ctrl is ListView)
                {
                    ctrl.BackColor = inputBg;
                    ctrl.ForeColor = textPrimary;
                }
                else if (ctrl is Label)
                {
                    if (ctrl == _lblTitle) ctrl.ForeColor = textPrimary;
                    else ctrl.ForeColor = textSecondary;
                }
                else if (ctrl is Button)
                {
                    Button b = (Button)ctrl;
                    if (b == _btnUnlock)
                    {
                        b.BackColor = dark ? Color.FromArgb(6, 78, 59) : Color.FromArgb(220, 252, 231);
                        b.ForeColor = dark ? Color.FromArgb(167, 243, 208) : Color.FromArgb(22, 101, 52);
                    }
                    else if (b == _btnRebootComputer || b == _btnLogoffUser)
                    {
                        b.BackColor = dark ? Color.FromArgb(127, 29, 29) : Color.FromArgb(185, 28, 28);
                        b.ForeColor = Color.White;
                    }
                    else if (b == _btnRefreshLockouts || b == _btnQuickRefresh)
                    {
                        b.BackColor = Color.FromArgb(37, 99, 235);
                        b.ForeColor = Color.White;
                    }
                    else
                    {
                        b.BackColor = btnBg;
                        b.ForeColor = textPrimary;
                        b.FlatAppearance.BorderColor = btnBorder;
                    }
                }
                else if (ctrl is Panel || ctrl is TableLayoutPanel || ctrl is FlowLayoutPanel)
                {
                    ctrl.BackColor = (ctrl == _headerPanel) ? surface : bg;
                }

                if (ctrl.HasChildren)
                {
                    ApplyThemeRecursive(ctrl, dark, bg, surface, textPrimary, textSecondary, inputBg, btnBg, btnBorder);
                }
            }
        }

        private static long GetInt64FromLargeInt(object val)
        {
            if (val == null) return 0;
            if (val is long) return (long)val;
            if (val is int) return (int)val;
            if (val is double) return (long)(double)val;
            try
            {
                Type t = val.GetType();
                int high = (int)t.InvokeMember("HighPart", BindingFlags.GetProperty, null, val, null);
                int low = (int)t.InvokeMember("LowPart", BindingFlags.GetProperty, null, val, null);
                return ((long)high << 32) | (uint)low;
            }
            catch
            {
                long parsed;
                if (long.TryParse(val.ToString(), out parsed)) return parsed;
                return 0;
            }
        }

        // -------------------------------------------------------------
        // CREDENTIAL & SETTINGS PERSISTENCE (SAVED DOMAIN & USERNAME ONLY)
        // Passwords are kept strictly in volatile memory and NEVER saved.
        // -------------------------------------------------------------
        private void LoadSavedSettings()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\AccountLockoutHelper", false))
                {
                    if (key != null)
                    {
                        object domObj = key.GetValue("LastDomain");
                        if (domObj != null) _savedDomain = domObj.ToString();

                        object userObj = key.GetValue("LastUsername");
                        if (userObj != null) _savedUsername = userObj.ToString();

                        object repoObj = key.GetValue("LastGitHubRepo");
                        if (repoObj != null && !string.IsNullOrEmpty(repoObj.ToString())) _savedGitHubRepo = repoObj.ToString();

                        object darkObj = key.GetValue("DarkMode");
                        if (darkObj != null)
                        {
                            string ds = darkObj.ToString().Trim();
                            _isDarkMode = ds == "1" || ds.Equals("true", StringComparison.OrdinalIgnoreCase);
                        }
                    }
                }
            }
            catch { }

            if (string.IsNullOrEmpty(_savedDomain) || string.IsNullOrEmpty(_savedUsername))
            {
                try
                {
                    string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                    string iniPath = Path.Combine(appData, @"AccountLockoutHelper\settings.ini");
                    if (File.Exists(iniPath))
                    {
                        string[] lines = File.ReadAllLines(iniPath);
                        for (int i = 0; i < lines.Length; i++)
                        {
                            string line = lines[i];
                            if (line.StartsWith("LastDomain=", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(_savedDomain))
                            {
                                _savedDomain = line.Substring("LastDomain=".Length).Trim();
                            }
                            else if (line.StartsWith("LastUsername=", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(_savedUsername))
                            {
                                _savedUsername = line.Substring("LastUsername=".Length).Trim();
                            }
                            else if (line.StartsWith("LastGitHubRepo=", StringComparison.OrdinalIgnoreCase))
                            {
                                _savedGitHubRepo = line.Substring("LastGitHubRepo=".Length).Trim();
                            }
                            else if (line.StartsWith("DarkMode=", StringComparison.OrdinalIgnoreCase))
                            {
                                string ds = line.Substring("DarkMode=".Length).Trim();
                                _isDarkMode = ds == "1" || ds.Equals("true", StringComparison.OrdinalIgnoreCase);
                            }
                        }
                    }
                }
                catch { }
            }

            // Auto-migrate legacy or invalid repository name to default GitHub repository
            if (string.IsNullOrEmpty(_savedGitHubRepo) ||
                _savedGitHubRepo.Equals("mkstewart88/Account-Lockout-Helper", StringComparison.OrdinalIgnoreCase) ||
                !DomainProfileManager.IsValidGitHubRepoSlug(_savedGitHubRepo))
            {
                _savedGitHubRepo = "mkstewart88/AD-AccountLockoutHelper";
            }
        }

        private void SaveSettings(string domain, string username, string repo = null)
        {
            _savedDomain = domain ?? "";
            _savedUsername = username ?? "";
            if (!string.IsNullOrEmpty(repo) && DomainProfileManager.IsValidGitHubRepoSlug(repo))
            {
                _savedGitHubRepo = repo.Trim();
            }

            // 1. Registry persistence in HKCU
            try
            {
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(@"Software\AccountLockoutHelper"))
                {
                    if (key != null)
                    {
                        key.SetValue("LastDomain", _savedDomain, RegistryValueKind.String);
                        key.SetValue("LastUsername", _savedUsername, RegistryValueKind.String);
                        key.SetValue("LastGitHubRepo", _savedGitHubRepo ?? "mkstewart88/AD-AccountLockoutHelper", RegistryValueKind.String);
                        key.SetValue("DarkMode", _isDarkMode ? "1" : "0", RegistryValueKind.String);
                    }
                }
            }
            catch { }

            // 2. Local AppData file fallback
            try
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string folder = Path.Combine(appData, "AccountLockoutHelper");
                if (!Directory.Exists(folder)) Directory.CreateDirectory(folder);
                string iniPath = Path.Combine(folder, "settings.ini");
                File.WriteAllText(
                    iniPath,
                    string.Format("LastDomain={0}\r\nLastUsername={1}\r\nLastGitHubRepo={2}\r\nDarkMode={3}\r\n",
                        _savedDomain,
                        _savedUsername,
                        _savedGitHubRepo,
                        _isDarkMode ? "1" : "0"));
            }
            catch { }
        }

        private DirectoryEntry CreateLdapRootEntry(string domainOverride = null, AuthSnapshot auth = null)
        {
            bool useCustom = auth != null ? auth.UseCustomCredentials : _useCustomCredentials;
            string customDom = auth != null ? auth.CustomDomain : _customDomain;
            string customUser = auth != null ? auth.CustomUsername : _customUsername;
            string customPass = auth != null ? auth.CustomPassword : _customPassword;

            string targetDom = !string.IsNullOrEmpty(domainOverride) && !domainOverride.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                ? domainOverride
                : (!string.IsNullOrEmpty(customDom) ? customDom : _domainName);

            bool isIpTarget = !string.IsNullOrEmpty(targetDom) && Regex.IsMatch(targetDom.Trim(), @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");
            AuthenticationTypes authFlags = isIpTarget
                ? (DomainProfileManager.ProtectedLdap | AuthenticationTypes.ServerBind)
                : DomainProfileManager.ProtectedLdap;

            if (useCustom && !string.IsNullOrEmpty(customUser))
            {
                string path = !string.IsNullOrEmpty(targetDom) ? "LDAP://" + targetDom : "LDAP://RootDSE";
                return new DirectoryEntry(path, customUser, customPass, authFlags);
            }
            else
            {
                if (!string.IsNullOrEmpty(targetDom))
                {
                    return new DirectoryEntry("LDAP://" + targetDom, null, null, authFlags);
                }
                else
                {
                    return new DirectoryEntry();
                }
            }
        }

        private DirectorySearcher CreateDirectorySearcher(string domainOverride = null, AuthSnapshot auth = null)
        {
            DirectoryEntry root = CreateLdapRootEntry(domainOverride, auth);
            return new DirectorySearcher(root) { ReferralChasing = ReferralChasingOption.None };
        }

        private DirectoryEntry GetDirectoryEntryFromPath(string path, AuthSnapshot auth = null)
        {
            if (string.IsNullOrEmpty(path)) return new DirectoryEntry();
            bool useCustom = auth != null ? auth.UseCustomCredentials : _useCustomCredentials;
            string customUser = auth != null ? auth.CustomUsername : _customUsername;
            string customPass = auth != null ? auth.CustomPassword : _customPassword;

            if (useCustom && !string.IsNullOrEmpty(customUser))
            {
                return new DirectoryEntry(path, customUser, customPass, DomainProfileManager.ProtectedLdap);
            }
            else
            {
                return new DirectoryEntry(path, null, null, DomainProfileManager.ProtectedLdap);
            }
        }

        private EventLogSession CreateEventLogSession(string targetServer, AuthSnapshot auth = null, SessionAuthentication authType = SessionAuthentication.Default)
        {
            bool useCustom = auth != null ? auth.UseCustomCredentials : _useCustomCredentials;
            string customUser = auth != null ? auth.CustomUsername : _customUsername;
            string customPass = auth != null ? auth.CustomPassword : _customPassword;

            if (useCustom && !string.IsNullOrEmpty(customUser) && customPass != null)
            {
                string dom;
                string user;
                AuthSnapshot resolvedSnap = auth ?? CaptureAuthSnapshot();
                ParseCredDomainAndUser(resolvedSnap, out dom, out user);

                using (SecureString secPass = new SecureString())
                {
                    for (int i = 0; i < customPass.Length; i++)
                    {
                        secPass.AppendChar(customPass[i]);
                    }
                    secPass.MakeReadOnly();

                    return new EventLogSession(targetServer, dom, user, secPass, authType);
                }
            }
            else
            {
                return new EventLogSession(targetServer);
            }
        }

        private PrincipalContext CreatePrincipalContext(string domainOverride = null, AuthSnapshot auth = null)
        {
            bool useCustom = auth != null ? auth.UseCustomCredentials : _useCustomCredentials;
            string customDom = auth != null ? auth.CustomDomain : _customDomain;
            string customUser = auth != null ? auth.CustomUsername : _customUsername;
            string customPass = auth != null ? auth.CustomPassword : _customPassword;

            string targetDom = !string.IsNullOrEmpty(domainOverride) && !domainOverride.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                ? domainOverride
                : (!string.IsNullOrEmpty(customDom) ? customDom : _domainName);

            if (useCustom && !string.IsNullOrEmpty(customUser))
            {
                return new PrincipalContext(ContextType.Domain, targetDom, null, ContextOptions.Negotiate | ContextOptions.Signing | ContextOptions.Sealing, customUser, customPass);
            }
            else
            {
                if (!string.IsNullOrEmpty(targetDom))
                {
                    return new PrincipalContext(ContextType.Domain, targetDom);
                }
                else
                {
                    return new PrincipalContext(ContextType.Domain);
                }
            }
        }

        private void UpdateAuthModeStatusLabel()
        {
            if (_authModeLabel == null || _authModeLabel.IsDisposed) return;

            if (_useCustomCredentials)
            {
                string profilePrefix = (_activeProfile != null && !string.IsNullOrEmpty(_activeProfile.Name))
                    ? (_activeProfile.Name + " | ")
                    : "";
                string displayUser = !string.IsNullOrEmpty(_customUsername) ? _customUsername : "Default";
                _authModeLabel.Text = string.Format("[{0}Auth: {1}\\{2}]", profilePrefix, _customDomain ?? "Auto", displayUser);
                _authModeLabel.ForeColor = _isDarkMode ? Color.FromArgb(74, 222, 128) : Color.FromArgb(22, 163, 74);
            }
            else
            {
                string joined = DomainProfileManager.GetJoinedComputerDomainSafe();
                string domDisplay = !string.IsNullOrEmpty(_domainName) && !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                    ? _domainName
                    : joined;
                _authModeLabel.Text = !string.IsNullOrEmpty(domDisplay)
                    ? string.Format("[{0} | Local Windows Creds]", domDisplay)
                    : "[Local Windows Creds]";
                _authModeLabel.ForeColor = _isDarkMode ? Color.FromArgb(96, 165, 250) : Color.FromArgb(37, 99, 235);
            }
        }

        private void OnFormShownStartup()
        {
            try
            {
                string stalePrevExe = Path.Combine(DomainProfileManager.AppDataRoot, @"Updates\AccountLockoutHelper-MultiDomain_prev.exe");
                if (File.Exists(stalePrevExe)) File.Delete(stalePrevExe);
            }
            catch { }

            UpdateHeaderMasterPassphraseButtonState();
            UpdateHeaderUpdateButtonState(false, "", null);
            UpdateAuthModeStatusLabel();

            MasterVaultMeta mv = DomainProfileManager.GetMasterVaultMeta();
            if (mv.Enabled)
            {
                using (StartupMasterPassphraseGateDialog gate = new StartupMasterPassphraseGateDialog(mv, _isDarkMode))
                {
                    if (gate.ShowDialog(this) != DialogResult.OK)
                    {
                        this.Close();
                        return;
                    }
                    _sessionMasterPassphrase = gate.EnteredPassphrase ?? "";
                }
            }

            System.Windows.Forms.Timer startupUpdateTimer = new System.Windows.Forms.Timer();
            startupUpdateTimer.Interval = 1800;
            startupUpdateTimer.Tick += (ts, te) =>
            {
                startupUpdateTimer.Stop();
                startupUpdateTimer.Dispose();
                if (!this.IsDisposed) StartStartupUpdateCheckAsync();
            };
            startupUpdateTimer.Start();

            StartStartupAutoDetectAsync();
        }

        private void StartStartupUpdateCheckAsync()
        {
            ThreadPool.QueueUserWorkItem(state =>
            {
                GitHubReleaseCheckResult res = DomainProfileManager.QueryGitHubLatestRelease(_savedGitHubRepo, APP_VERSION, false);
                if (this.IsDisposed) return;
                try
                {
                    this.BeginInvoke((Action)(() =>
                    {
                        if (this.IsDisposed) return;
                        if (res != null && res.Success)
                        {
                            _startupLatestVersion = res.LatestVersion ?? "";
                            _startupReleaseNotes = res.ChangelogText ?? "";
                            _startupDownloadUrl = res.ExeDownloadUrl ?? "";
                            if (!string.IsNullOrEmpty(res.Repository)) _savedGitHubRepo = res.Repository;
                            string tip = res.IsNewer
                                ? string.Format("Update Available: v{0} (Installed: v{1}) - Click to update & view changelog.", _startupLatestVersion, APP_VERSION)
                                : string.Format("Up to date: v{0} - Click to open updater & changelog.", APP_VERSION);
                            UpdateHeaderUpdateButtonState(res.IsNewer, _startupLatestVersion, tip);
                        }
                        else
                        {
                            UpdateHeaderUpdateButtonState(false, "", string.Format("Installed: v{0} - Click to check for updates.", APP_VERSION));
                        }
                    }));
                }
                catch { }
            });
        }

        private void StartStartupAutoDetectAsync()
        {
            _isStartupDetectBusy = true;
            UpdateProgressBarVisibility();
            _statusLabel.Text = "Checking current network domain and saved credential profiles...";

            ThreadPool.QueueUserWorkItem(state =>
            {
                string joinedDomain = "";
                List<string> liveNicSuffixes = new List<string>();
                string pluggedDomain = "";
                bool pluggedIsJoinedDomain = false;
                bool localJoinedReachable = false;
                DomainProfile matchedProfile = null;
                NetworkProbeResult matchedProbe = null;
                CredValidationResult preValidated = null;

                try
                {
                    joinedDomain = DomainProfileManager.GetJoinedComputerDomainSafe();
                    liveNicSuffixes = DomainProfileManager.GetLiveNicDnsSuffixes();

                    // 1. Detect what AD domain the PC is currently plugged into via active NIC DNS suffixes
                    foreach (string suf in liveNicSuffixes)
                    {
                        if (string.IsNullOrEmpty(suf)) continue;
                        NetworkProbeResult pr = DomainProfileManager.TestDomainNetworkReachable(suf, suf, liveNicSuffixes);
                        if (pr != null && pr.Reachable)
                        {
                            pluggedDomain = suf;
                            matchedProbe = pr;
                            break;
                        }
                    }

                    // 2. Match saved profiles sequentially (NIC matching -> Active -> Others)
                    List<DomainProfile> candidates = DomainProfileManager.GetOrderedProbeCandidateProfiles(_domainStore, _activeProfile, liveNicSuffixes);
                    DomainProfile exactCredMatch = null;
                    DomainProfile fallbackReachableCredMatch = null;
                    DomainProfile matchingProfileNoCred = null;

                    if (!string.IsNullOrEmpty(pluggedDomain))
                    {
                        foreach (DomainProfile cand in candidates)
                        {
                            if (!DomainProfileManager.DomainsMatch(cand.TargetDomain, pluggedDomain)) continue;
                            CredentialHealthMeta hm = DomainProfileManager.GetCredentialHealthMeta(cand);
                            bool hasVaultOrTripped = hm.HasSavedCred || hm.CircuitBreakerTripped;
                            if (hasVaultOrTripped && exactCredMatch == null)
                            {
                                exactCredMatch = cand;
                            }
                            else if (matchingProfileNoCred == null)
                            {
                                matchingProfileNoCred = cand;
                            }
                        }
                    }

                    // 3. Probe remaining saved profiles with credentials sequentially when pluggedDomain is empty
                    //    or differs from joinedDomain (handles VPNs, NetBIOS single-label profiles, or empty DHCP suffix)
                    bool detectedIsJoined = !string.IsNullOrEmpty(pluggedDomain) &&
                        !string.IsNullOrEmpty(joinedDomain) &&
                        DomainProfileManager.DomainsMatch(pluggedDomain, joinedDomain);
                    if (exactCredMatch == null && !detectedIsJoined)
                    {
                        foreach (DomainProfile cand in candidates)
                        {
                            CredentialHealthMeta hm = DomainProfileManager.GetCredentialHealthMeta(cand);
                            if (!hm.HasSavedCred && !hm.CircuitBreakerTripped) continue;
                            NetworkProbeResult pr = DomainProfileManager.TestDomainNetworkReachable(cand.TargetDomain, cand.TargetServer, liveNicSuffixes);
                            if (pr != null && pr.Reachable)
                            {
                                matchedProbe = pr;
                                fallbackReachableCredMatch = cand;
                                break;
                            }
                        }
                    }

                    // 4. If still no pluggedDomain detected, check whether the computer's joined domain is reachable
                    if (string.IsNullOrEmpty(pluggedDomain) && fallbackReachableCredMatch == null && !string.IsNullOrEmpty(joinedDomain))
                    {
                        NetworkProbeResult joinedProbe = DomainProfileManager.TestDomainNetworkReachable(joinedDomain, joinedDomain, liveNicSuffixes);
                        if (joinedProbe != null && joinedProbe.Reachable)
                        {
                            pluggedDomain = joinedDomain;
                            matchedProbe = joinedProbe;

                            foreach (DomainProfile cand in candidates)
                            {
                                if (!DomainProfileManager.DomainsMatch(cand.TargetDomain, pluggedDomain)) continue;
                                CredentialHealthMeta hm = DomainProfileManager.GetCredentialHealthMeta(cand);
                                if ((hm.HasSavedCred || hm.CircuitBreakerTripped) && exactCredMatch == null)
                                {
                                    exactCredMatch = cand;
                                }
                                else if (matchingProfileNoCred == null)
                                {
                                    matchingProfileNoCred = cand;
                                }
                            }
                        }
                    }

                    matchedProfile = exactCredMatch ?? fallbackReachableCredMatch ?? matchingProfileNoCred;
                    if (matchedProfile != null)
                    {
                        if (string.IsNullOrEmpty(pluggedDomain) && matchedProbe != null && matchedProbe.Reachable)
                        {
                            pluggedDomain = matchedProfile.TargetDomain;
                        }

                        CredentialHealthMeta mhm = DomainProfileManager.GetCredentialHealthMeta(matchedProfile);
                        if (mhm.HasSavedCred || mhm.CircuitBreakerTripped)
                        {
                            preValidated = DomainProfileManager.ValidateStoredCredential(matchedProfile, _sessionMasterPassphrase, true, matchedProbe);
                        }
                    }

                    pluggedIsJoinedDomain = !string.IsNullOrEmpty(pluggedDomain) &&
                        !string.IsNullOrEmpty(joinedDomain) &&
                        DomainProfileManager.DomainsMatch(pluggedDomain, joinedDomain);

                    // 5. Fallback when domain could not be auto-detected:
                    //    Try Local Joined Windows creds -> otherwise prompt user.
                    bool alreadyConnectedOrPromptAction = preValidated != null &&
                        (preValidated.Healthy || preValidated.Tripped || preValidated.NeedsPassphrase);

                    if (!alreadyConnectedOrPromptAction && !pluggedIsJoinedDomain && !string.IsNullOrEmpty(joinedDomain))
                    {
                        try
                        {
                            using (DirectoryEntry rootDse = new DirectoryEntry("LDAP://" + joinedDomain + "/RootDSE"))
                            {
                                object test = rootDse.NativeObject;
                                if (test != null)
                                {
                                    localJoinedReachable = true;
                                    pluggedDomain = joinedDomain;
                                }
                            }
                        }
                        catch { }
                    }
                }
                catch { }

                if (this.IsDisposed) return;
                try
                {
                    this.BeginInvoke((Action)(() =>
                    {
                        if (this.IsDisposed) return;
                        _isStartupDetectBusy = false;
                        UpdateProgressBarVisibility();

                        // Case 1: Saved encrypted credentials matched plugged-in domain (or Primary fallback) and validated cleanly
                        if (matchedProfile != null && preValidated != null && preValidated.Healthy)
                        {
                            _activeProfile = matchedProfile;
                            _domainStore.ActiveProfileId = matchedProfile.Id;
                            matchedProfile.LastUsedUtc = DateTime.UtcNow.ToString("o");
                            DomainProfileManager.SaveProfiles(_domainStore);

                            _useCustomCredentials = true;
                            _customDomain = !string.IsNullOrEmpty(preValidated.TargetDomain) ? preValidated.TargetDomain : matchedProfile.TargetDomain;
                            _customUsername = !string.IsNullOrEmpty(preValidated.Username) ? preValidated.Username : matchedProfile.AdminUsername;
                            _customPassword = preValidated.Password;
                            _loadedFromVault = true;
                            SaveSettings(_customDomain, _customUsername);
                            _statusLabel.Text = string.Format("Auto-connected to '{0}' ({1}) using saved protected credentials.", matchedProfile.Name, _customDomain);
                            UpdateAuthModeStatusLabel();
                            StartRefreshAsync();
                            return;
                        }

                        // Case 1b: 1-Strike Circuit Breaker tripped on matched profile -> notify & prompt
                        if (matchedProfile != null && preValidated != null && preValidated.Tripped)
                        {
                            _activeProfile = matchedProfile;
                            _domainStore.ActiveProfileId = matchedProfile.Id;
                            _useCustomCredentials = false;
                            _customDomain = matchedProfile.TargetDomain;
                            _customUsername = matchedProfile.AdminUsername;
                            _customPassword = null;
                            _loadedFromVault = false;
                            UpdateAuthModeStatusLabel();

                            MessageBox.Show(
                                this,
                                string.Format(
                                    "CREDENTIAL SAFETY GUARD on profile '{0}' ({1}):\r\n\r\n{2}\r\n\r\nSaved credentials were cleared automatically to prevent AD lockout. Please re-enter fresh credentials.",
                                    matchedProfile.Name,
                                    matchedProfile.TargetDomain,
                                    preValidated.Detail),
                                "Saved Credentials Cleared for Safety",
                                MessageBoxButtons.OK,
                                MessageBoxIcon.Warning);

                            ShowDomainSetupPrompt(pluggedDomain, joinedDomain, matchedProfile);
                            return;
                        }

                        // Case 1c: Vault locked by Master Passphrase
                        if (matchedProfile != null && preValidated != null && preValidated.NeedsPassphrase)
                        {
                            _activeProfile = matchedProfile;
                            _domainStore.ActiveProfileId = matchedProfile.Id;
                            _useCustomCredentials = false;
                            _customDomain = matchedProfile.TargetDomain;
                            _customUsername = matchedProfile.AdminUsername;
                            _customPassword = null;
                            _loadedFromVault = false;
                            _statusLabel.Text = string.Format("Profile '{0}' detected, but vault requires Master Passphrase. Click 'Switch Domain / Auth'.", matchedProfile.Name);
                            UpdateAuthModeStatusLabel();
                            return;
                        }

                        // Case 2: Plugged into (or fell back to) the computer's joined domain -> automatically use local Windows creds
                        if (pluggedIsJoinedDomain || localJoinedReachable)
                        {
                            _activeProfile = null;
                            _useCustomCredentials = false;
                            _customDomain = null;
                            _customUsername = null;
                            _customPassword = null;
                            _loadedFromVault = false;
                            _statusLabel.Text = string.Format("Connected to joined domain '{0}' automatically with local Windows credentials.", joinedDomain);
                            UpdateAuthModeStatusLabel();
                            StartRefreshAsync();
                            return;
                        }

                        // Case 3 & 4: Plugged into a DIFFERENT domain without saved creds, OR cannot detect a domain -> prompt user
                        ShowDomainSetupPrompt(pluggedDomain, joinedDomain, matchedProfile);
                    }));
                }
                catch { }
            });
        }

        private void ShowDomainSetupPrompt(string pluggedDomain, string joinedDomain, DomainProfile existingProfile)
        {
            using (DomainSetupPromptDialog promptDlg = new DomainSetupPromptDialog(_domainStore, pluggedDomain, joinedDomain, existingProfile, _sessionMasterPassphrase, _isDarkMode))
            {
                if (promptDlg.ShowDialog(this) == DialogResult.OK)
                {
                    DomainProfile chosen = promptDlg.ResultProfile;
                    _activeProfile = chosen;
                    if (chosen != null)
                    {
                        _domainStore.ActiveProfileId = chosen.Id;
                        DomainProfileManager.SaveProfiles(_domainStore);
                    }

                    if (promptDlg.UseLocalIntegratedAuth)
                    {
                        _useCustomCredentials = false;
                        _customDomain = null;
                        _customUsername = null;
                        _customPassword = null;
                        _loadedFromVault = false;
                    }
                    else
                    {
                        _useCustomCredentials = true;
                        _customDomain = promptDlg.TargetDomain;
                        _customUsername = promptDlg.Username;
                        _customPassword = promptDlg.Password;
                        _loadedFromVault = promptDlg.LoadedFromVault;
                        SaveSettings(_customDomain, _customUsername);
                    }

                    UpdateAuthModeStatusLabel();
                    StartRefreshAsync();
                }
                else
                {
                    _statusLabel.Text = string.IsNullOrEmpty(pluggedDomain)
                        ? "No domain selected. Click 'Switch Domain / Auth' to configure a domain and credentials."
                        : string.Format("Skipped credential entry for '{0}'. Click 'Switch Domain / Auth' to connect.", pluggedDomain);
                    UpdateAuthModeStatusLabel();
                }
            }
        }

        private void MasterPassphraseClick(object sender, EventArgs e)
        {
            using (MasterPassphraseDialog dlg = new MasterPassphraseDialog(_domainStore, _sessionMasterPassphrase, _isDarkMode))
            {
                dlg.ShowDialog(this);
                if (dlg.AppWasReset)
                {
                    _sessionMasterPassphrase = "";
                    _activeProfile = null;
                    _useCustomCredentials = false;
                    _customDomain = null;
                    _customUsername = null;
                    _customPassword = null;
                    _savedDomain = "";
                    _savedUsername = "";
                    _loadedFromVault = false;
                    _statusLabel.Text = "Application reset complete. All saved profiles, passphrase settings, and domain data deleted.";
                    UpdateAuthModeStatusLabel();
                }
                else
                {
                    _sessionMasterPassphrase = dlg.UpdatedSessionPassphrase ?? _sessionMasterPassphrase;
                }
                UpdateHeaderMasterPassphraseButtonState();
            }
        }

        private void SwitchDomainClick(object sender, EventArgs e)
        {
            string joinedDom = DomainProfileManager.GetJoinedComputerDomainSafe();
            string fallbackDom = !string.IsNullOrEmpty(_customDomain)
                ? _customDomain
                : (!string.IsNullOrEmpty(_savedDomain)
                    ? _savedDomain
                    : (!string.IsNullOrEmpty(_domainName) && !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase) ? _domainName : joinedDom));

            using (DomainCredentialsDialog dlg = new DomainCredentialsDialog(_domainStore, _activeProfile, fallbackDom, _savedUsername, _sessionMasterPassphrase, _isDarkMode))
            {
                DialogResult res = dlg.ShowDialog(this);
                if (dlg.SelectedProfile != null)
                {
                    _activeProfile = dlg.SelectedProfile;
                    _domainStore.ActiveProfileId = _activeProfile.Id;
                }
                else
                {
                    _activeProfile = DomainProfileManager.GetActiveProfile(_domainStore);
                }

                if (res == DialogResult.OK)
                {
                    if (dlg.UseLocalIntegratedAuth)
                    {
                        _activeProfile = null;
                        _useCustomCredentials = false;
                        _customDomain = null;
                        _customUsername = null;
                        _customPassword = null;
                        _loadedFromVault = false;
                    }
                    else
                    {
                        string domInput = (dlg.DomainName ?? "").Trim();
                        string userInput = (dlg.Username ?? "").Trim();

                        if (string.IsNullOrEmpty(domInput))
                        {
                            MessageBox.Show("Please enter a target domain name or Domain Controller hostname.", "Domain Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            return;
                        }

                        _useCustomCredentials = true;
                        _customDomain = domInput;
                        _customUsername = userInput;
                        _customPassword = dlg.Password;
                        _loadedFromVault = dlg.LoadedFromVault;

                        SaveSettings(_customDomain, _customUsername);
                    }

                    // Clear previous domain state before scanning the newly selected domain/credentials
                    _currentLockedUsers.Clear();
                    _historicalUsers.Clear();
                    _discoveredDCs.Clear();
                    _selectedUser = null;
                    _selectedComputer = null;
                    _selectedSession = null;
                    _accountLoadSeq++;
                    _quserLoadSeq++;
                    _isAccountBusy = false;
                    _isQuserBusy = false;
                    PopulateAccountLists();
                    if (_countsLabel != null) _countsLabel.Text = "Locked: 0  |  Historical: 0";

                    UpdateAuthModeStatusLabel();
                    StartRefreshAsync();
                }
                else
                {
                    UpdateAuthModeStatusLabel();
                }
            }
        }

        private void OpenGitHubClick(object sender, EventArgs e)
        {
            try
            {
                string target = string.IsNullOrEmpty(_savedGitHubRepo) ? "mkstewart88/AD-AccountLockoutHelper" : _savedGitHubRepo.Trim();
                string url;
                if (DomainProfileManager.IsValidGitHubRepoSlug(target))
                {
                    url = "https://github.com/" + target;
                }
                else if (DomainProfileManager.IsAllowedGitHubUrl(target))
                {
                    url = target;
                }
                else
                {
                    url = "https://github.com/mkstewart88/AD-AccountLockoutHelper";
                }
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Could not open GitHub repository in browser: " + ex.Message, "GitHub Link", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void CheckForUpdatesClick(object sender, EventArgs e)
        {
            using (UpdateDialog dlg = new UpdateDialog(APP_VERSION, _savedGitHubRepo, _isDarkMode, res =>
            {
                if (res != null && res.Success)
                {
                    _startupLatestVersion = res.LatestVersion ?? "";
                    _startupReleaseNotes = res.ChangelogText ?? "";
                    _startupDownloadUrl = res.ExeDownloadUrl ?? "";
                    UpdateHeaderUpdateButtonState(res.IsNewer, res.LatestVersion, null);
                }
            }))
            {
                dlg.ShowDialog(this);
                if (!string.IsNullOrEmpty(dlg.Repository) && !dlg.Repository.Equals(_savedGitHubRepo, StringComparison.OrdinalIgnoreCase))
                {
                    _savedGitHubRepo = dlg.Repository;
                    SaveSettings(_savedDomain, _savedUsername, _savedGitHubRepo);
                }
            }
        }

        // -------------------------------------------------------------
        // ACTIVE DIRECTORY DISCOVERY & EVENT LOG SCANNING
        // (CRITICAL: EXCLUDES DISABLED USER ACCOUNTS)
        // -------------------------------------------------------------
        private void StartRefreshAsync()
        {
            int scanSeq = ++_scanLoadSeq;
            int windowDays = _scanWindowDays;
            AuthSnapshot auth = CaptureAuthSnapshot();

            if (_btnRefreshLockouts != null) _btnRefreshLockouts.Enabled = false;
            if (_btnQuickRefresh != null) _btnQuickRefresh.Enabled = false;
            if (_cboScanWindow != null) _cboScanWindow.Enabled = false;

            lock (_ptrCacheLock)
            {
                _ptrCache.Clear();
            }

            _isScanBusy = true;
            UpdateProgressBarVisibility();
            _statusLabel.Text = string.Format("Discovering Active Directory Domain Controllers and pulling logs ({0}d window)...", windowDays);

            ThreadPool.QueueUserWorkItem(state =>
            {
                List<string> dcs = new List<string>();
                List<UserRecord> lockedUsers = new List<UserRecord>();
                List<UserRecord> historicalUsers = new List<UserRecord>();
                Dictionary<string, bool> disabledAccountCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                string domainName = "Unknown";
                string errorMsg = null;
                bool guardTripped = false;
                string ldapAuthError = null;
                string eventLogAuthError = null;
                bool hasCredAuthFailure = false;

                try
                {
                    // 1. Discover Domain Controllers (supports custom domain, specific DC/IP, or local computer joined domain)
                    if (auth.UseCustomCredentials)
                    {
                        if (!DomainProfileManager.IsValidRemoteTarget(auth.CustomDomain) ||
                            string.IsNullOrWhiteSpace(auth.CustomUsername) || string.IsNullOrEmpty(auth.CustomPassword))
                        {
                            throw new InvalidOperationException("Enter a valid domain or DC hostname and credentials in Switch Domain / Auth.");
                        }
                        domainName = auth.CustomDomain;
                        try
                        {
                            DirectoryContext dirCtx = new DirectoryContext(DirectoryContextType.Domain,
                                auth.CustomDomain, auth.CustomUsername, auth.CustomPassword);
                            using (Domain customDomain = Domain.GetDomain(dirCtx))
                            {
                                if (!string.IsNullOrEmpty(customDomain.Name)) domainName = customDomain.Name;
                                foreach (DomainController dc in customDomain.DomainControllers)
                                {
                                    using (dc) { dcs.Add(dc.Name); }
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            if (auth.LoadedFromVault && auth.ActiveProfile != null && DomainProfileManager.TestIsBadCredentialError(ex.Message))
                            {
                                DomainProfileManager.RemoveProfileCredentialVault(auth.ActiveProfile, true, "CLEARED", "DC discovery rejected saved credentials: " + ex.Message);
                                guardTripped = true;
                                throw new Exception("CREDENTIAL SAFETY GUARD: Active Directory rejected saved credentials for profile '" + auth.ActiveProfile.Name + "'. Saved password was cleared immediately to prevent AD lockout.");
                            }
                            if (DomainProfileManager.TestIsBadCredentialError(ex.Message))
                            {
                                hasCredAuthFailure = true;
                                ldapAuthError = ex.Message;
                                throw;
                            }

                            // Handle explicit DC hostname or IPv4 target by probing RootDSE with ServerBind
                            try
                            {
                                AuthenticationTypes rFlags = DomainProfileManager.ProtectedLdap | AuthenticationTypes.ServerBind;
                                string rootDsePath = "LDAP://" + auth.CustomDomain.Trim() + "/RootDSE";
                                using (DirectoryEntry rootDse = new DirectoryEntry(rootDsePath,
                                    auth.CustomUsername, auth.CustomPassword, rFlags))
                                {
                                    object dcDns = rootDse.Properties["dnsHostName"].Value;
                                    object defNc = rootDse.Properties["defaultNamingContext"].Value;
                                    if (dcDns != null && !string.IsNullOrEmpty(dcDns.ToString()))
                                    {
                                        string dcNameStr = dcDns.ToString().Trim();
                                        dcs.Add(dcNameStr);
                                        if (defNc != null)
                                        {
                                            MatchCollection dcParts = Regex.Matches(defNc.ToString(), @"DC=([^,]+)", RegexOptions.IgnoreCase);
                                            if (dcParts.Count > 0)
                                            {
                                                List<string> labels = new List<string>();
                                                foreach (Match m in dcParts) labels.Add(m.Groups[1].Value.Trim());
                                                domainName = string.Join(".", labels.ToArray());
                                            }
                                        }
                                    }
                                }
                            }
                            catch (Exception rEx)
                            {
                                if (DomainProfileManager.TestIsBadCredentialError(rEx.Message))
                                {
                                    hasCredAuthFailure = true;
                                    ldapAuthError = rEx.Message;
                                    if (auth.LoadedFromVault && auth.ActiveProfile != null)
                                    {
                                        DomainProfileManager.RemoveProfileCredentialVault(auth.ActiveProfile, true, "CLEARED",
                                            "DC bind rejected saved credentials: " + rEx.Message);
                                        guardTripped = true;
                                        throw new Exception("CREDENTIAL SAFETY GUARD: Active Directory rejected saved credentials for profile '" + auth.ActiveProfile.Name + "'. Saved password was cleared immediately to prevent AD lockout.");
                                    }
                                    throw;
                                }
                            }

                            if (dcs.Count == 0)
                            {
                                try
                                {
                                    IPHostEntry hostEntry = Dns.GetHostEntry(auth.CustomDomain);
                                    if (hostEntry != null && !string.IsNullOrEmpty(hostEntry.HostName))
                                    {
                                        dcs.Add(hostEntry.HostName);
                                    }
                                    else
                                    {
                                        dcs.Add(auth.CustomDomain);
                                    }
                                }
                                catch
                                {
                                    dcs.Add(auth.CustomDomain);
                                }
                            }
                        }
                    }
                    else
                    {
                        try
                        {
                            using (Domain currentDomain = Domain.GetCurrentDomain())
                            {
                                domainName = currentDomain.Name;
                                foreach (DomainController dc in currentDomain.DomainControllers)
                                {
                                    using (dc) { dcs.Add(dc.Name); }
                                }
                            }
                        }
                        catch
                        {
                            string logonServer = Environment.GetEnvironmentVariable("LOGONSERVER");
                            if (!string.IsNullOrEmpty(logonServer))
                            {
                                dcs.Add(logonServer.TrimStart('\\'));
                            }
                            string userDomain = Environment.GetEnvironmentVariable("USERDNSDOMAIN");
                            if (!string.IsNullOrEmpty(userDomain)) domainName = userDomain;
                        }
                    }

                    if (dcs.Count == 0)
                    {
                        errorMsg = "No Active Directory Domain Controllers could be contacted. Verify network, VPN, or credentials.";
                    }
                    else
                    {
                        // Pre-map discovered DC IPs so Notable Client IPs identify DCs even without DNS PTR zones
                        DomainProfileManager.RunBoundedParallel(dcs, 4, delegate(string dcHost)
                        {
                            if (this.IsDisposed || scanSeq != _scanLoadSeq) return;
                            try
                            {
                                IPAddress[] addrs = Dns.GetHostAddresses(dcHost);
                                lock (_ptrCacheLock)
                                {
                                    foreach (IPAddress a in addrs)
                                    {
                                        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                                        {
                                            string ipKey = a.ToString();
                                            if (!_ptrCache.ContainsKey(ipKey))
                                            {
                                                _ptrCache[ipKey] = dcHost;
                                            }
                                        }
                                    }
                                }
                            }
                            catch { }
                        });

                        // 2. Query Currently Locked Accounts via LDAP
                        string ldapTarget = auth.UseCustomCredentials && dcs.Count == 1 ? dcs[0] : domainName;
                        long? domainLockoutDuration = null;
                        try
                        {
                            using (DirectoryEntry policyRoot = CreateLdapRootEntry(ldapTarget, auth))
                            {
                                if (policyRoot.Properties.Contains("lockoutDuration") && policyRoot.Properties["lockoutDuration"].Count > 0)
                                {
                                    domainLockoutDuration = GetInt64FromLargeInt(policyRoot.Properties["lockoutDuration"][0]);
                                }
                            }
                        }
                        catch { }

                        try
                        {
                            using (DirectoryEntry root = CreateLdapRootEntry(ldapTarget, auth))
                            using (DirectorySearcher searcher = new DirectorySearcher(root) { ReferralChasing = ReferralChasingOption.None })
                            {
                                searcher.Filter = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lockoutTime>=1))";
                                searcher.PageSize = 500;
                                searcher.PropertiesToLoad.AddRange(new string[] {
                                    "samaccountname", "displayname", "userprincipalname", "mail",
                                    "department", "title", "useraccountcontrol", "badpwdcount",
                                    "lastbadpasswordattempt", "pwdlastset", "lockouttime",
                                    "lastlogontimestamp", "accountexpires", "memberof", "msds-resultantpso"
                                });

                                using (SearchResultCollection results = searcher.FindAll())
                                {
                                    foreach (SearchResult res in results)
                                    {
                                        string sam = res.Properties["samaccountname"].Count > 0 ? (string)res.Properties["samaccountname"][0] : "";
                                        string disp = res.Properties["displayname"].Count > 0 ? (string)res.Properties["displayname"][0] : sam;
                                        string upn = res.Properties["userprincipalname"].Count > 0 ? (string)res.Properties["userprincipalname"][0] : "";
                                        string email = res.Properties["mail"].Count > 0 ? (string)res.Properties["mail"][0] : "";
                                        string dept = res.Properties["department"].Count > 0 ? (string)res.Properties["department"][0] : "";
                                        string title = res.Properties["title"].Count > 0 ? (string)res.Properties["title"][0] : "";

                                        int uac = res.Properties["useraccountcontrol"].Count > 0 ? Convert.ToInt32(res.Properties["useraccountcontrol"][0]) : 0;
                                        bool isDisabled = (uac & 2) != 0;
                                        if (isDisabled) continue;

                                        int badPwd = res.Properties["badpwdcount"].Count > 0 ? Convert.ToInt32(res.Properties["badpwdcount"][0]) : 0;

                                        if (!string.IsNullOrEmpty(sam))
                                        {
                                            disabledAccountCache[sam] = false;

                                            bool isActivelyLocked = false;
                                            bool lockResolved = false;
                                            try
                                            {
                                                using (DirectoryEntry de = GetDirectoryEntryFromPath(res.Path, auth))
                                                {
                                                    isActivelyLocked = (bool)de.InvokeGet("IsAccountLocked");
                                                    lockResolved = true;
                                                }
                                            }
                                            catch
                                            {
                                                try
                                                {
                                                    using (PrincipalContext pctx = CreatePrincipalContext(domainName, auth))
                                                    {
                                                        using (UserPrincipal up = UserPrincipal.FindByIdentity(pctx, sam))
                                                        {
                                                            if (up != null)
                                                            {
                                                                isActivelyLocked = up.IsAccountLockedOut();
                                                                lockResolved = true;
                                                            }
                                                        }
                                                    }
                                                }
                                                catch { isActivelyLocked = false; }
                                            }

                                            // Tier-3 fallback: compute active lockout directly from raw lockoutTime + domain lockoutDuration
                                            if (!lockResolved && res.Properties.Contains("lockouttime") && res.Properties["lockouttime"].Count > 0)
                                            {
                                                long rawLockFt = GetInt64FromLargeInt(res.Properties["lockouttime"][0]);
                                                if (rawLockFt > 0)
                                                {
                                                    if (!domainLockoutDuration.HasValue || domainLockoutDuration.Value == 0 || domainLockoutDuration.Value == long.MinValue)
                                                    {
                                                        isActivelyLocked = true;
                                                    }
                                                    else
                                                    {
                                                        try
                                                        {
                                                            DateTime lockUtc = DateTime.FromFileTimeUtc(rawLockFt);
                                                            long durTicks = Math.Abs(domainLockoutDuration.Value);
                                                            isActivelyLocked = lockUtc.AddTicks(durTicks) > DateTime.UtcNow;
                                                        }
                                                        catch { isActivelyLocked = true; }
                                                    }
                                                }
                                            }

                                            UserRecord uRec = new UserRecord
                                            {
                                                SamAccountName = sam,
                                                DisplayName = disp,
                                                UserPrincipalName = upn,
                                                EmailAddress = email,
                                                Department = dept,
                                                Title = title,
                                                Enabled = true,
                                                IsCurrentlyLocked = isActivelyLocked,
                                                BadPasswordCount = badPwd,
                                                PasswordNeverExpires = (uac & 0x10000) != 0
                                            };

                                            if (res.Properties.Contains("pwdlastset") && res.Properties["pwdlastset"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(res.Properties["pwdlastset"][0]);
                                                if (ft == 0) uRec.MustChangePasswordAtNextLogon = true;
                                                else { try { uRec.PasswordLastSet = DateTime.FromFileTime(ft); } catch { } }
                                            }
                                            if (res.Properties.Contains("lastbadpasswordattempt") && res.Properties["lastbadpasswordattempt"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(res.Properties["lastbadpasswordattempt"][0]);
                                                if (ft > 0) { try { uRec.LastBadPasswordAttempt = DateTime.FromFileTime(ft); } catch { } }
                                            }
                                            if (res.Properties.Contains("lastlogontimestamp") && res.Properties["lastlogontimestamp"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(res.Properties["lastlogontimestamp"][0]);
                                                if (ft > 0) { try { uRec.LastLogonTimestamp = DateTime.FromFileTime(ft); } catch { } }
                                            }
                                            if (res.Properties.Contains("accountexpires") && res.Properties["accountexpires"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(res.Properties["accountexpires"][0]);
                                                if (ft > 0 && ft != 9223372036854775807L && ft != 0x7FFFFFFFFFFFFFFFL) { try { uRec.AccountExpires = DateTime.FromFileTime(ft); } catch { } }
                                            }
                                            if (res.Properties.Contains("memberof"))
                                            {
                                                foreach (object grp in res.Properties["memberof"])
                                                {
                                                    string grpStr = grp != null ? grp.ToString() : "";
                                                    if (grpStr.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                                                    {
                                                        int commaIdx = grpStr.IndexOf(',');
                                                        string grpName = commaIdx > 3 ? grpStr.Substring(3, commaIdx - 3) : grpStr.Substring(3);
                                                        uRec.MemberOfGroups.Add(grpName);
                                                    }
                                                }
                                            }

                                            if (res.Properties.Contains("msds-resultantpso") && res.Properties["msds-resultantpso"].Count > 0)
                                            {
                                                string psoStr = res.Properties["msds-resultantpso"][0].ToString();
                                                if (psoStr.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                                                {
                                                    int commaIdx = psoStr.IndexOf(',');
                                                    uRec.ResultantPSO = commaIdx > 3 ? psoStr.Substring(3, commaIdx - 3) : psoStr.Substring(3);
                                                }
                                                else
                                                {
                                                    uRec.ResultantPSO = psoStr;
                                                }
                                            }

                                            if (isActivelyLocked)
                                            {
                                                lockedUsers.Add(uRec);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            Debug.WriteLine("LDAP query error: " + ex.Message);
                            ldapAuthError = ex.Message;
                            if (DomainProfileManager.TestIsBadCredentialError(ex.Message))
                            {
                                hasCredAuthFailure = true;
                            }
                            if (auth.LoadedFromVault && auth.ActiveProfile != null && DomainProfileManager.TestIsBadCredentialError(ex.Message))
                            {
                                DomainProfileManager.RemoveProfileCredentialVault(auth.ActiveProfile, true, "CLEARED", "LDAP bind rejected saved credentials: " + ex.Message);
                                guardTripped = true;
                                dcs.Clear();
                                throw new Exception("CREDENTIAL SAFETY GUARD: Active Directory rejected saved credentials for profile '" + auth.ActiveProfile.Name + "'. Saved password was cleared immediately to prevent AD lockout.");
                            }
                        }

                        // 3. Bounded parallel scan of Event 4740 / 4767 across Domain Controllers
                        Dictionary<string, List<LockoutEventItem>> eventMap = new Dictionary<string, List<LockoutEventItem>>(StringComparer.OrdinalIgnoreCase);
                        object eventMapLock = new object();
                        long windowMs = (long)windowDays * 86400000L;
                        int completedDcs = 0;
                        int totalDcs = dcs.Count;
                        string queryStr = string.Format("*[System[((EventID=4740 or EventID=4767)) and TimeCreated[timediff(@SystemTime) <= {0}]]]", windowMs);

                        Action<string> scanSingleDc = delegate(string dc)
                        {
                            if (guardTripped || this.IsDisposed || scanSeq != _scanLoadSeq) return;
                            try
                            {
                                using (EventLogSession session = CreateEventLogSession(dc, auth))
                                {
                                    EventLogQuery elq = new EventLogQuery("Security", PathType.LogName, queryStr);
                                    elq.Session = session;
                                    elq.ReverseDirection = true;

                                    using (EventLogReader reader = new EventLogReader(elq))
                                    {
                                        Stopwatch dcSw = Stopwatch.StartNew();
                                        EventRecord record;
                                        int count = 0;
                                        while (count < 800 && dcSw.ElapsedMilliseconds <= 15000 && (record = reader.ReadEvent(TimeSpan.FromSeconds(3))) != null)
                                        {
                                            using (record)
                                            {
                                                count++;
                                                int eventId = record.Id;
                                                string xml = "";
                                                try { xml = record.ToXml() ?? ""; } catch { }
                                                string rawUser = GetNamedEventDataFromXml(xml, "TargetUserName");
                                                string caller = eventId == 4740
                                                    ? GetNamedEventDataFromXml(xml, "TargetDomainName")
                                                    : null;
                                                string unlockedBy = null;

                                                if (eventId == 4767)
                                                {
                                                    string subUser = GetNamedEventDataFromXml(xml, "SubjectUserName");
                                                    string subDomain = GetNamedEventDataFromXml(xml, "SubjectDomainName");
                                                    if (!string.IsNullOrEmpty(subUser))
                                                    {
                                                        unlockedBy = !string.IsNullOrEmpty(subDomain) ? subDomain + "\\" + subUser : subUser;
                                                    }
                                                }

                                                if (!string.IsNullOrEmpty(rawUser))
                                                {
                                                    string cleanUser = NormalizeAccount(rawUser);
                                                    if (string.Equals(cleanUser, "SYSTEM", StringComparison.OrdinalIgnoreCase) ||
                                                        string.Equals(cleanUser, "ANONYMOUS LOGON", StringComparison.OrdinalIgnoreCase))
                                                        continue;

                                                    LockoutEventItem item = new LockoutEventItem
                                                    {
                                                        TimeCreated = record.TimeCreated ?? DateTime.Now,
                                                        EventId = eventId,
                                                        CallerComputer = !string.IsNullOrEmpty(caller) ? NormalizeComputer(caller) : null,
                                                        UnlockedBy = unlockedBy,
                                                        DomainController = dc,
                                                        RecordId = record.RecordId ?? 0
                                                    };

                                                    lock (eventMapLock)
                                                    {
                                                        if (!eventMap.ContainsKey(cleanUser))
                                                            eventMap[cleanUser] = new List<LockoutEventItem>();
                                                        eventMap[cleanUser].Add(item);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            catch (Exception ex)
                            {
                                Debug.WriteLine("DC Event log error on " + dc + ": " + ex.Message);
                                lock (eventMapLock)
                                {
                                    if (string.IsNullOrEmpty(eventLogAuthError)) eventLogAuthError = ex.Message;
                                    if (DomainProfileManager.TestIsBadCredentialError(ex.Message)) hasCredAuthFailure = true;
                                    if (auth.LoadedFromVault && auth.ActiveProfile != null && DomainProfileManager.TestIsBadCredentialError(ex.Message))
                                    {
                                        if (!guardTripped)
                                        {
                                            DomainProfileManager.RemoveProfileCredentialVault(auth.ActiveProfile, true, "CLEARED", "Event Log auth rejected saved credentials: " + ex.Message);
                                            guardTripped = true;
                                            errorMsg = "CREDENTIAL SAFETY GUARD: Event Log query rejected saved credentials for profile '" + auth.ActiveProfile.Name + "'. Saved password was cleared immediately to prevent AD lockout.";
                                        }
                                    }
                                }
                            }
                            finally
                            {
                                int doneCount = Interlocked.Increment(ref completedDcs);
                                if (!this.IsDisposed && scanSeq == _scanLoadSeq)
                                {
                                    try
                                    {
                                        this.BeginInvoke((Action)(() =>
                                        {
                                            if (!this.IsDisposed && scanSeq == _scanLoadSeq)
                                            {
                                                _statusLabel.Text = string.Format("Scanning Security logs: {0} ({1}/{2} DCs)...", dc, doneCount, totalDcs);
                                            }
                                        }));
                                    }
                                    catch { }
                                }
                            }
                        };

                        if (auth.LoadedFromVault && dcs.Count > 1)
                        {
                            // Probe the first DC sequentially so the 1-strike credential guard trips before fanning out.
                            scanSingleDc(dcs[0]);
                            if (!guardTripped && !hasCredAuthFailure && !this.IsDisposed && scanSeq == _scanLoadSeq)
                            {
                                List<string> remainingDcs = new List<string>(dcs.Count - 1);
                                for (int di = 1; di < dcs.Count; di++) remainingDcs.Add(dcs[di]);
                                DomainProfileManager.RunBoundedParallel(remainingDcs, 4, scanSingleDc);
                            }
                        }
                        else
                        {
                            DomainProfileManager.RunBoundedParallel(dcs, 4, scanSingleDc);
                        }

                        // Sort all event lists by TimeCreated descending so newest events appear first
                        foreach (var list in eventMap.Values)
                        {
                            list.Sort((a, b) => b.TimeCreated.CompareTo(a.TimeCreated));
                        }

                        // Attach events to currently locked users
                        HashSet<string> currentSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        foreach (UserRecord u in lockedUsers)
                        {
                            currentSet.Add(u.SamAccountName);
                            if (eventMap.ContainsKey(u.SamAccountName))
                            {
                                u.Events = eventMap[u.SamAccountName];
                                u.EventCount = u.Events.Count;
                                if (u.Events.Count > 0)
                                {
                                    u.LatestEventTime = u.Events[0].TimeCreated;
                                    LockoutEventItem latestLock = u.Events.Find(e => !string.IsNullOrEmpty(e.CallerComputer));
                                    if (latestLock != null)
                                    {
                                        u.LatestCaller = latestLock.CallerComputer;
                                        u.LatestDC = latestLock.DomainController;
                                    }
                                    else
                                    {
                                        u.LatestCaller = u.Events[0].CallerComputer ?? "";
                                        u.LatestDC = u.Events[0].DomainController;
                                    }
                                }
                            }
                        }

                        // Attach events to historical users (from LDAP expired lockouts)
                        HashSet<string> histSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        foreach (UserRecord u in historicalUsers)
                        {
                            histSet.Add(u.SamAccountName);
                            if (eventMap.ContainsKey(u.SamAccountName))
                            {
                                u.Events = eventMap[u.SamAccountName];
                                u.EventCount = u.Events.Count;
                                if (u.Events.Count > 0)
                                {
                                    u.LatestEventTime = u.Events[0].TimeCreated;
                                    LockoutEventItem latestLock = u.Events.Find(e => !string.IsNullOrEmpty(e.CallerComputer));
                                    if (latestLock != null)
                                    {
                                        u.LatestCaller = latestLock.CallerComputer;
                                        u.LatestDC = latestLock.DomainController;
                                    }
                                    else
                                    {
                                        u.LatestCaller = u.Events[0].CallerComputer ?? "";
                                        u.LatestDC = u.Events[0].DomainController;
                                    }
                                }
                            }
                        }

                        // Batch-fetch AD attributes for historical users in chunks of 25 (eliminates N+1 LDAP roundtrips)
                        List<string> pendingSams = new List<string>();
                        foreach (var kvp in eventMap)
                        {
                            if (!currentSet.Contains(kvp.Key) && !histSet.Contains(kvp.Key) && !disabledAccountCache.ContainsKey(kvp.Key))
                            {
                                pendingSams.Add(kvp.Key);
                            }
                        }

                        Dictionary<string, HistoricalAdInfo> histAdCache = new Dictionary<string, HistoricalAdInfo>(StringComparer.OrdinalIgnoreCase);
                        string[] histProps = new string[] {
                            "samaccountname", "displayname", "useraccountcontrol", "mail", "department", "title",
                            "userprincipalname", "pwdlastset", "badpwdcount", "lastbadpasswordattempt",
                            "lastlogontimestamp", "accountexpires", "memberof", "msds-resultantpso"
                        };

                        for (int offset = 0; offset < pendingSams.Count; offset += 25)
                        {
                            int chunkLen = Math.Min(25, pendingSams.Count - offset);
                            StringBuilder orFilter = new StringBuilder("(&(objectCategory=person)(objectClass=user)(|");
                            for (int k = 0; k < chunkLen; k++)
                            {
                                orFilter.Append("(samaccountname=");
                                orFilter.Append(DomainProfileManager.EscapeLdapFilterValue(pendingSams[offset + k]));
                                orFilter.Append(")");
                            }
                            orFilter.Append("))");

                            try
                            {
                                using (DirectoryEntry root = CreateLdapRootEntry(domainName, auth))
                                using (DirectorySearcher searcher = new DirectorySearcher(root) { ReferralChasing = ReferralChasingOption.None })
                                {
                                    searcher.Filter = orFilter.ToString();
                                    searcher.PageSize = 200;
                                    searcher.PropertiesToLoad.AddRange(histProps);
                                    using (SearchResultCollection batchRes = searcher.FindAll())
                                    {
                                        foreach (SearchResult sr in batchRes)
                                        {
                                            if (sr == null || !sr.Properties.Contains("samaccountname") || sr.Properties["samaccountname"].Count == 0)
                                                continue;
                                            string srSam = (string)sr.Properties["samaccountname"][0];
                                            if (string.IsNullOrEmpty(srSam)) continue;

                                            int uac = sr.Properties["useraccountcontrol"].Count > 0 ? Convert.ToInt32(sr.Properties["useraccountcontrol"][0]) : 0;
                                            bool srDisabled = (uac & 2) != 0;
                                            disabledAccountCache[srSam] = srDisabled;

                                            HistoricalAdInfo info = new HistoricalAdInfo();
                                            info.IsDisabled = srDisabled;
                                            info.DisplayName = (sr.Properties.Contains("displayname") && sr.Properties["displayname"].Count > 0) ? (string)sr.Properties["displayname"][0] : srSam;
                                            info.UserPrincipalName = (sr.Properties.Contains("userprincipalname") && sr.Properties["userprincipalname"].Count > 0) ? (string)sr.Properties["userprincipalname"][0] : srSam;
                                            info.Email = (sr.Properties.Contains("mail") && sr.Properties["mail"].Count > 0) ? (string)sr.Properties["mail"][0] : "";
                                            info.Department = (sr.Properties.Contains("department") && sr.Properties["department"].Count > 0) ? (string)sr.Properties["department"][0] : "";
                                            info.Title = (sr.Properties.Contains("title") && sr.Properties["title"].Count > 0) ? (string)sr.Properties["title"][0] : "";
                                            info.BadPwdCount = (sr.Properties.Contains("badpwdcount") && sr.Properties["badpwdcount"].Count > 0) ? Convert.ToInt32(sr.Properties["badpwdcount"][0]) : 0;
                                            info.PasswordNeverExpires = (uac & 0x10000) != 0;
                                            info.MemberOfGroups = new List<string>();

                                            if (sr.Properties.Contains("pwdlastset") && sr.Properties["pwdlastset"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(sr.Properties["pwdlastset"][0]);
                                                if (ft == 0) info.MustChangeAtNextLogon = true;
                                                else { try { info.PasswordLastSet = DateTime.FromFileTime(ft); } catch { } }
                                            }
                                            if (sr.Properties.Contains("lastbadpasswordattempt") && sr.Properties["lastbadpasswordattempt"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(sr.Properties["lastbadpasswordattempt"][0]);
                                                if (ft > 0) { try { info.LastBadPasswordAttempt = DateTime.FromFileTime(ft); } catch { } }
                                            }
                                            if (sr.Properties.Contains("lastlogontimestamp") && sr.Properties["lastlogontimestamp"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(sr.Properties["lastlogontimestamp"][0]);
                                                if (ft > 0) { try { info.LastLogonTimestamp = DateTime.FromFileTime(ft); } catch { } }
                                            }
                                            if (sr.Properties.Contains("accountexpires") && sr.Properties["accountexpires"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(sr.Properties["accountexpires"][0]);
                                                if (ft > 0 && ft != 9223372036854775807L && ft != 0x7FFFFFFFFFFFFFFFL) { try { info.AccountExpires = DateTime.FromFileTime(ft); } catch { } }
                                            }
                                            if (sr.Properties.Contains("memberof"))
                                            {
                                                foreach (object grp in sr.Properties["memberof"])
                                                {
                                                    string grpStr = grp != null ? grp.ToString() : "";
                                                    if (grpStr.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                                                    {
                                                        int commaIdx = grpStr.IndexOf(',');
                                                        string grpName = commaIdx > 3 ? grpStr.Substring(3, commaIdx - 3) : grpStr.Substring(3);
                                                        info.MemberOfGroups.Add(grpName);
                                                    }
                                                }
                                            }
                                            if (sr.Properties.Contains("msds-resultantpso") && sr.Properties["msds-resultantpso"].Count > 0)
                                            {
                                                string psoStr = sr.Properties["msds-resultantpso"][0].ToString();
                                                if (psoStr.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                                                {
                                                    int commaIdx = psoStr.IndexOf(',');
                                                    info.ResultantPSO = commaIdx > 3 ? psoStr.Substring(3, commaIdx - 3) : psoStr.Substring(3);
                                                }
                                                else
                                                {
                                                    info.ResultantPSO = psoStr;
                                                }
                                            }

                                            histAdCache[srSam] = info;
                                        }
                                    }
                                }
                            }
                            catch { }
                        }

                        // Build historical list (excluding disabled accounts in AD)
                        foreach (var kvp in eventMap)
                        {
                            string sam = kvp.Key;
                            if (currentSet.Contains(sam) || histSet.Contains(sam)) continue;

                            bool isDisabled = disabledAccountCache.ContainsKey(sam) && disabledAccountCache[sam];
                            if (isDisabled) continue;

                            HistoricalAdInfo info = histAdCache.ContainsKey(sam) ? histAdCache[sam] : null;
                            if (info != null && info.IsDisabled) continue;

                            LockoutEventItem histLock = kvp.Value.Find(e => !string.IsNullOrEmpty(e.CallerComputer));
                            string histCaller = histLock != null ? histLock.CallerComputer : (kvp.Value.Count > 0 ? (kvp.Value[0].CallerComputer ?? "") : "");
                            string histDC = histLock != null ? histLock.DomainController : (kvp.Value.Count > 0 ? kvp.Value[0].DomainController : "");

                            historicalUsers.Add(new UserRecord
                            {
                                SamAccountName = sam,
                                DisplayName = info != null ? info.DisplayName : sam,
                                UserPrincipalName = info != null ? info.UserPrincipalName : sam,
                                EmailAddress = info != null ? info.Email : "",
                                Department = info != null ? info.Department : "",
                                Title = info != null ? info.Title : "",
                                Enabled = true,
                                IsCurrentlyLocked = false,
                                BadPasswordCount = info != null ? info.BadPwdCount : 0,
                                PasswordLastSet = info != null ? info.PasswordLastSet : null,
                                LastBadPasswordAttempt = info != null ? info.LastBadPasswordAttempt : null,
                                LastLogonTimestamp = info != null ? info.LastLogonTimestamp : null,
                                AccountExpires = info != null ? info.AccountExpires : null,
                                MustChangePasswordAtNextLogon = info != null && info.MustChangeAtNextLogon,
                                PasswordNeverExpires = info != null && info.PasswordNeverExpires,
                                MemberOfGroups = info != null && info.MemberOfGroups != null ? info.MemberOfGroups : new List<string>(),
                                ResultantPSO = info != null ? info.ResultantPSO : null,
                                Events = kvp.Value,
                                EventCount = kvp.Value.Count,
                                LatestEventTime = kvp.Value.Count > 0 ? (DateTime?)kvp.Value[0].TimeCreated : null,
                                LatestCaller = histCaller,
                                LatestDC = histDC
                            });
                        }

                        // Enforce: ONLY include historical users that have > 0 recent lockout events!
                        historicalUsers.RemoveAll(u => u.Events == null || u.Events.Count == 0);
                        historicalUsers.Sort((a, b) => Nullable.Compare(b.LatestEventTime, a.LatestEventTime));

                        if (!guardTripped && errorMsg == null && lockedUsers.Count == 0 && historicalUsers.Count == 0 &&
                            (hasCredAuthFailure || (!string.IsNullOrEmpty(ldapAuthError) && !string.IsNullOrEmpty(eventLogAuthError))))
                        {
                            string errDetail = !string.IsNullOrEmpty(ldapAuthError) ? ldapAuthError : eventLogAuthError;
                            errorMsg = "AUTHENTICATION OR PERMISSION ERROR: " + errDetail;
                        }
                    }
                }
                catch (Exception ex)
                {
                    errorMsg = ex.Message;
                }

                if (this.IsDisposed) return;
                try
                {
                    this.BeginInvoke((Action)(() =>
                    {
                        if (this.IsDisposed || scanSeq != _scanLoadSeq) return;

                        if (_btnRefreshLockouts != null) _btnRefreshLockouts.Enabled = true;
                        if (_btnQuickRefresh != null) _btnQuickRefresh.Enabled = true;
                        if (_cboScanWindow != null) _cboScanWindow.Enabled = true;

                        _isScanBusy = false;
                        UpdateProgressBarVisibility();

                        if (guardTripped)
                        {
                            _customPassword = null;
                            _loadedFromVault = false;
                            _useCustomCredentials = false;
                        }

                        _discoveredDCs = dcs;
                        _domainName = domainName;

                        _domainInfoLabel.Text = string.Format("Domain: {0} ({1} DCs online)", domainName, dcs.Count);

                        bool isAuthFailureMsg = errorMsg != null && errorMsg.StartsWith("AUTHENTICATION OR PERMISSION ERROR", StringComparison.OrdinalIgnoreCase);
                        if (errorMsg != null && (dcs.Count == 0 || guardTripped || isAuthFailureMsg || errorMsg.StartsWith("CREDENTIAL SAFETY GUARD", StringComparison.OrdinalIgnoreCase)))
                        {
                            _statusLabel.Text = "Notice: " + errorMsg;
                            UpdateAuthModeStatusLabel();
                            bool isTripped = guardTripped || errorMsg.StartsWith("CREDENTIAL SAFETY GUARD", StringComparison.OrdinalIgnoreCase);
                            string msgTitle = isTripped ? "Credential Safety Guard Triggered" : (isAuthFailureMsg ? "Authentication Failed" : "Domain Connection Notice");
                            string msgBody = isTripped
                                ? errorMsg + "\r\n\r\nWould you like to open Switch Domain / Auth to enter fresh credentials now?"
                                : (isAuthFailureMsg
                                    ? string.Format("Unable to query Active Directory or Security Event Logs on '{0}'.\r\n\r\nDetails: {1}\r\n\r\nWould you like to open Switch Domain / Auth to check or update your credentials?", domainName, errorMsg)
                                    : "Could not contact an Active Directory Domain Controller for the local computer.\r\n\r\n" +
                                      "If this machine is not domain-joined or is running on a remote/home network, you can switch domains and specify custom credentials.\r\n\r\n" +
                                      "Would you like to specify a target domain and credentials now?");
                            MessageBoxIcon msgIcon = (isTripped || isAuthFailureMsg) ? MessageBoxIcon.Warning : MessageBoxIcon.Question;

                            DialogResult promptChoice = MessageBox.Show(
                                msgBody,
                                msgTitle,
                                MessageBoxButtons.YesNo,
                                msgIcon);

                            if (promptChoice == DialogResult.Yes)
                            {
                                SwitchDomainClick(null, null);
                            }
                            return;
                        }

                        _currentLockedUsers = lockedUsers;
                        _historicalUsers = historicalUsers;
                        PopulateAccountLists();

                        _statusLabel.Text = string.Format("Logs pulled ({0}d). Currently locked: {1} | Historically locked: {2}. Click an account to load caller computers and forensics.", windowDays, lockedUsers.Count, historicalUsers.Count);
                        _countsLabel.Text = string.Format("Locked: {0}  |  Historical: {1}", lockedUsers.Count, historicalUsers.Count);
                    }));
                }
                catch { }
            });
        }

        private bool MatchesAccountFilter(UserRecord u, string filterLower)
        {
            if (u == null) return false;
            if (string.IsNullOrEmpty(filterLower)) return true;
            if (!string.IsNullOrEmpty(u.SamAccountName) && u.SamAccountName.ToLowerInvariant().Contains(filterLower)) return true;
            if (!string.IsNullOrEmpty(u.DisplayName) && u.DisplayName.ToLowerInvariant().Contains(filterLower)) return true;
            if (!string.IsNullOrEmpty(u.LatestCaller) && u.LatestCaller.ToLowerInvariant().Contains(filterLower)) return true;
            return false;
        }

        private void PopulateAccountLists(string preserveSam = null)
        {
            string filterLower = (_txtAccountFilter != null && !string.IsNullOrEmpty(_txtAccountFilter.Text))
                ? _txtAccountFilter.Text.Trim().ToLowerInvariant()
                : "";

            _lstCurrentAccounts.SelectedIndexChanged -= AccountSelectionChanged;
            _lstHistoricalAccounts.SelectedIndexChanged -= AccountSelectionChanged;

            _lstCurrentAccounts.BeginUpdate();
            _lstCurrentAccounts.Items.Clear();
            foreach (var u in _currentLockedUsers)
            {
                if (MatchesAccountFilter(u, filterLower))
                {
                    _lstCurrentAccounts.Items.Add(u);
                }
            }
            _lstCurrentAccounts.EndUpdate();

            _lstHistoricalAccounts.BeginUpdate();
            _lstHistoricalAccounts.Items.Clear();
            foreach (var u in _historicalUsers)
            {
                if (MatchesAccountFilter(u, filterLower))
                {
                    _lstHistoricalAccounts.Items.Add(u);
                }
            }
            _lstHistoricalAccounts.EndUpdate();

            UserRecord preservedRecord = null;
            if (!string.IsNullOrEmpty(preserveSam))
            {
                for (int i = 0; i < _lstCurrentAccounts.Items.Count; i++)
                {
                    UserRecord cand = _lstCurrentAccounts.Items[i] as UserRecord;
                    if (cand != null && string.Equals(cand.SamAccountName, preserveSam, StringComparison.OrdinalIgnoreCase))
                    {
                        _lstCurrentAccounts.SelectedIndex = i;
                        preservedRecord = cand;
                        break;
                    }
                }
                if (preservedRecord == null)
                {
                    for (int i = 0; i < _lstHistoricalAccounts.Items.Count; i++)
                    {
                        UserRecord cand = _lstHistoricalAccounts.Items[i] as UserRecord;
                        if (cand != null && string.Equals(cand.SamAccountName, preserveSam, StringComparison.OrdinalIgnoreCase))
                        {
                            _lstHistoricalAccounts.SelectedIndex = i;
                            preservedRecord = cand;
                            break;
                        }
                    }
                }
            }

            _lstCurrentAccounts.SelectedIndexChanged += AccountSelectionChanged;
            _lstHistoricalAccounts.SelectedIndexChanged += AccountSelectionChanged;

            if (preservedRecord != null)
            {
                _selectedUser = preservedRecord;
                _btnUnlock.Enabled = preservedRecord.IsCurrentlyLocked;
                _btnResetPassword.Enabled = true;

                HashSet<string> preservedCallers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (object obj in _lstCallerComputers.Items)
                {
                    CallerComputerItem ci = obj as CallerComputerItem;
                    if (ci != null && !string.IsNullOrEmpty(ci.ComputerName)) preservedCallers.Add(ci.ComputerName);
                }
                foreach (object obj in _lstNotableIPs.Items)
                {
                    CallerComputerItem ii = obj as CallerComputerItem;
                    if (ii != null && !string.IsNullOrEmpty(ii.ComputerName)) preservedCallers.Add(ii.ComputerName);
                }
                RenderAccountDetails(preservedRecord, preservedCallers);
                return;
            }

            _selectedUser = null;
            _selectedComputer = null;
            _selectedSession = null;
            _accountLoadSeq++;
            _quserLoadSeq++;
            _isAccountBusy = false;
            _isQuserBusy = false;
            UpdateProgressBarVisibility();

            _lstCallerComputers.Items.Clear();
            _lstNotableIPs.Items.Clear();
            _lvSessions.Items.Clear();
            _btnUnlock.Enabled = false;
            _btnResetPassword.Enabled = false;
            _btnLogoffUser.Enabled = false;
            _btnRebootComputer.Enabled = false;

            if (_currentLockedUsers.Count > 0 || _historicalUsers.Count > 0)
            {
                if (_lstCurrentAccounts.Items.Count == 0 && _lstHistoricalAccounts.Items.Count == 0 && !string.IsNullOrEmpty(filterLower))
                {
                    _rtbAccountDetails.Text = string.Format("No accounts match filter '{0}'. Clear the filter box above to see all accounts.", _txtAccountFilter.Text.Trim());
                }
                else
                {
                    _rtbAccountDetails.Text = "Domain lockout logs have been pulled.\r\n\r\nClick an account in the lists above to pull targeted forensics (4625, 4771, 4624) and load its caller computers / notable client IPs.";
                }
            }
            else
            {
                _rtbAccountDetails.Text = "No currently locked or recent historical lockout accounts were found across the domain.";
            }
            _rtbComputerDetails.Text = "Select an account on the left, then click a caller computer or notable IP above to inspect its Active Directory record and run QUSER.";
        }

        private string ResolvePtrWithTimeout(string ipString, int timeoutMs)
        {
            if (string.IsNullOrEmpty(ipString)) return null;
            lock (_ptrCacheLock)
            {
                string cached;
                if (_ptrCache.TryGetValue(ipString, out cached))
                {
                    return cached;
                }
            }

            string resolved = null;
            try
            {
                IPAddress addr;
                if (IPAddress.TryParse(ipString, out addr))
                {
                    IAsyncResult ar = Dns.BeginGetHostEntry(addr, null, null);
                    if (ar.AsyncWaitHandle.WaitOne(timeoutMs))
                    {
                        IPHostEntry entry = Dns.EndGetHostEntry(ar);
                        if (entry != null && !string.IsNullOrEmpty(entry.HostName))
                        {
                            resolved = entry.HostName;
                        }
                    }
                }
            }
            catch { }

            lock (_ptrCacheLock)
            {
                _ptrCache[ipString] = resolved;
            }
            return resolved;
        }

        // -------------------------------------------------------------
        // USER SELECTION & POPULATE CALLER COMPUTERS
        // -------------------------------------------------------------
        private void AccountSelectionChanged(object sender, EventArgs e)
        {
            ListBox lst = sender as ListBox;
            if (lst == null || lst.SelectedItem == null) return;

            // Deselect the other list box so only one account is highlighted at a time
            if (lst == _lstCurrentAccounts && _lstHistoricalAccounts.SelectedItem != null)
            {
                _lstHistoricalAccounts.SelectedIndexChanged -= AccountSelectionChanged;
                _lstHistoricalAccounts.ClearSelected();
                _lstHistoricalAccounts.SelectedIndexChanged += AccountSelectionChanged;
            }
            else if (lst == _lstHistoricalAccounts && _lstCurrentAccounts.SelectedItem != null)
            {
                _lstCurrentAccounts.SelectedIndexChanged -= AccountSelectionChanged;
                _lstCurrentAccounts.ClearSelected();
                _lstCurrentAccounts.SelectedIndexChanged += AccountSelectionChanged;
            }

            _selectedUser = lst.SelectedItem as UserRecord;
            if (_selectedUser == null) return;

            _btnUnlock.Enabled = _selectedUser.IsCurrentlyLocked;
            _btnResetPassword.Enabled = true;

            // Clear previous computer & QUSER sessions so QUSER never runs before a caller computer/IP is clicked
            _selectedComputer = null;
            _selectedSession = null;
            _quserLoadSeq++;
            _isQuserBusy = false;
            _lstCallerComputers.SelectedIndexChanged -= CallerSelectionChanged;
            _lstCallerComputers.BeginUpdate();
            _lstCallerComputers.Items.Clear();
            Dictionary<string, CallerComputerItem> initCallers = new Dictionary<string, CallerComputerItem>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, CallerComputerItem> initIps = new Dictionary<string, CallerComputerItem>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(_selectedUser.LatestCaller))
            {
                string lc = _selectedUser.LatestCaller;
                if (Regex.IsMatch(lc, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
                {
                    initIps[lc] = new CallerComputerItem { ComputerName = lc, EventCount = 1, LatestEvent = _selectedUser.LatestEventTime };
                }
                else
                {
                    initCallers[lc] = new CallerComputerItem { ComputerName = lc, EventCount = 1, LatestEvent = _selectedUser.LatestEventTime };
                }
            }
            foreach (var evt in _selectedUser.Events)
            {
                if (!string.IsNullOrEmpty(evt.CallerComputer))
                {
                    string c = evt.CallerComputer;
                    bool isIp = Regex.IsMatch(c, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");
                    Dictionary<string, CallerComputerItem> dict = isIp ? initIps : initCallers;
                    if (!dict.ContainsKey(c)) dict[c] = new CallerComputerItem { ComputerName = c, EventCount = 0, LatestEvent = evt.TimeCreated };
                    dict[c].EventCount++;
                    if (dict[c].LatestEvent == null || evt.TimeCreated > dict[c].LatestEvent) dict[c].LatestEvent = evt.TimeCreated;
                }
                if (!string.IsNullOrEmpty(evt.SourceIp))
                {
                    string sip = evt.SourceIp;
                    if (!initIps.ContainsKey(sip)) initIps[sip] = new CallerComputerItem { ComputerName = sip, EventCount = 0, LatestEvent = evt.TimeCreated };
                    initIps[sip].EventCount++;
                    if (initIps[sip].LatestEvent == null || evt.TimeCreated > initIps[sip].LatestEvent) initIps[sip].LatestEvent = evt.TimeCreated;
                }
            }
            foreach (var cItem in initCallers.Values) _lstCallerComputers.Items.Add(cItem);
            _lstCallerComputers.ClearSelected();
            _lstCallerComputers.EndUpdate();
            _lstCallerComputers.SelectedIndexChanged += CallerSelectionChanged;

            _lstNotableIPs.SelectedIndexChanged -= NotableIpSelectionChanged;
            _lstNotableIPs.BeginUpdate();
            _lstNotableIPs.Items.Clear();
            foreach (var ipItem in initIps.Values)
            {
                lock (_ptrCacheLock)
                {
                    string cachedHost;
                    if (_ptrCache.TryGetValue(ipItem.ComputerName, out cachedHost) && !string.IsNullOrEmpty(cachedHost))
                    {
                        ipItem.ResolvedHostname = cachedHost;
                    }
                }
                _lstNotableIPs.Items.Add(ipItem);
            }
            _lstNotableIPs.ClearSelected();
            _lstNotableIPs.EndUpdate();
            _lstNotableIPs.SelectedIndexChanged += NotableIpSelectionChanged;

            _lvSessions.Items.Clear();
            _btnLogoffUser.Enabled = false;
            _btnRebootComputer.Enabled = false;
            _rtbComputerDetails.Text = (_lstCallerComputers.Items.Count > 0 || _lstNotableIPs.Items.Count > 0)
                ? "Showing cached caller computers and notable IPs while targeted forensics finish loading...\r\n\r\nYou may click any item above now to run QUSER."
                : "Loading caller computers and notable IPs for selected account...";

            // Render immediate summary from cached events while targeted forensics & caller computers load
            RenderAccountDetails(_selectedUser, new HashSet<string>());

            UserRecord targetForForensics = _selectedUser;
            int loadSeq = ++_accountLoadSeq;
            AuthSnapshot auth = CaptureAuthSnapshot();
            List<LockoutEventItem> existingEventsSnapshot = new List<LockoutEventItem>(targetForForensics.Events);
            string latestCallerSnapshot = targetForForensics.LatestCaller;
            DateTime? latestTimeSnapshot = targetForForensics.LatestEventTime;

            _isAccountBusy = true;
            UpdateProgressBarVisibility();
            _statusLabel.Text = string.Format("Loading targeted forensics (4625, 4771, 4624) and caller computers / notable IPs for {0}...", targetForForensics.SamAccountName);

            int windowDays = _scanWindowDays;
            ThreadPool.QueueUserWorkItem(state =>
            {
                List<LockoutEventItem> deepEvents = FetchTargetedForensicEventsList(targetForForensics, auth, windowDays);
                if (this.IsDisposed || loadSeq != _accountLoadSeq) return;

                List<LockoutEventItem> combinedEvents = new List<LockoutEventItem>(existingEventsSnapshot);
                foreach (var de in deepEvents)
                {
                    if (!combinedEvents.Exists(ev => ev.EventId == de.EventId && ev.RecordId == de.RecordId && ev.DomainController == de.DomainController))
                    {
                        combinedEvents.Add(de);
                    }
                }
                combinedEvents.Sort((a, b) => b.TimeCreated.CompareTo(a.TimeCreated));

                // 1. Build Caller Computers (Workstations / Servers)
                Dictionary<string, CallerComputerItem> callerMap = new Dictionary<string, CallerComputerItem>(StringComparer.OrdinalIgnoreCase);
                if (!string.IsNullOrEmpty(latestCallerSnapshot) && !Regex.IsMatch(latestCallerSnapshot, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
                {
                    callerMap[latestCallerSnapshot] = new CallerComputerItem
                    {
                        ComputerName = latestCallerSnapshot,
                        EventCount = 1,
                        LatestEvent = latestTimeSnapshot
                    };
                }

                foreach (var evt in combinedEvents)
                {
                    string target = !string.IsNullOrEmpty(evt.CallerComputer) ? evt.CallerComputer : null;
                    if (!string.IsNullOrEmpty(target) && !Regex.IsMatch(target, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
                    {
                        if (!callerMap.ContainsKey(target))
                        {
                            callerMap[target] = new CallerComputerItem
                            {
                                ComputerName = target,
                                EventCount = 0,
                                LatestEvent = evt.TimeCreated
                            };
                        }
                        callerMap[target].EventCount++;
                        if (callerMap[target].LatestEvent == null || evt.TimeCreated > callerMap[target].LatestEvent)
                        {
                            callerMap[target].LatestEvent = evt.TimeCreated;
                        }
                    }
                }

                // 2. Build Notable Client IPs & run Reverse DNS PTR lookup with bounded parallelism & 1500ms timeout
                Dictionary<string, CallerComputerItem> ipMap = new Dictionary<string, CallerComputerItem>(StringComparer.OrdinalIgnoreCase);
                foreach (var evt in combinedEvents)
                {
                    string ipTarget = !string.IsNullOrEmpty(evt.SourceIp) ? evt.SourceIp : null;
                    if (string.IsNullOrEmpty(ipTarget) && !string.IsNullOrEmpty(evt.CallerComputer) && Regex.IsMatch(evt.CallerComputer, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
                    {
                        ipTarget = evt.CallerComputer;
                    }

                    if (!string.IsNullOrEmpty(ipTarget))
                    {
                        if (!ipMap.ContainsKey(ipTarget))
                        {
                            ipMap[ipTarget] = new CallerComputerItem
                            {
                                ComputerName = ipTarget,
                                EventCount = 0,
                                LatestEvent = evt.TimeCreated
                            };
                        }
                        ipMap[ipTarget].EventCount++;
                        if (ipMap[ipTarget].LatestEvent == null || evt.TimeCreated > ipMap[ipTarget].LatestEvent)
                        {
                            ipMap[ipTarget].LatestEvent = evt.TimeCreated;
                        }
                    }
                }

                List<CallerComputerItem> ipList = new List<CallerComputerItem>(ipMap.Values);
                DomainProfileManager.RunBoundedParallel(ipList, 4, delegate(CallerComputerItem item)
                {
                    if (this.IsDisposed || loadSeq != _accountLoadSeq) return;
                    string resolved = ResolvePtrWithTimeout(item.ComputerName, 700);
                    if (!string.IsNullOrEmpty(resolved))
                    {
                        item.ResolvedHostname = resolved;
                    }
                });

                List<CallerComputerItem> filteredIpItems = new List<CallerComputerItem>();
                HashSet<string> seenResolvedShortHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var item in ipList)
                {
                    bool skip = false;
                    if (!string.IsNullOrEmpty(item.ResolvedHostname))
                    {
                        string shortHost = item.ResolvedHostname.Contains(".") ? item.ResolvedHostname.Split('.')[0] : item.ResolvedHostname;

                        CallerComputerItem matchingCaller = null;
                        foreach (var kvp in callerMap)
                        {
                            string cShort = kvp.Key.Contains(".") ? kvp.Key.Split('.')[0] : kvp.Key;
                            if (string.Equals(shortHost, cShort, StringComparison.OrdinalIgnoreCase))
                            {
                                matchingCaller = kvp.Value;
                                break;
                            }
                        }

                        if (matchingCaller != null)
                        {
                            skip = true;
                            matchingCaller.EventCount += item.EventCount;
                            if (item.LatestEvent.HasValue && (!matchingCaller.LatestEvent.HasValue || item.LatestEvent > matchingCaller.LatestEvent))
                            {
                                matchingCaller.LatestEvent = item.LatestEvent;
                            }
                            if (!matchingCaller.AssociatedIPs.Contains(item.ComputerName))
                            {
                                matchingCaller.AssociatedIPs.Add(item.ComputerName);
                            }
                        }

                        if (!skip)
                        {
                            if (seenResolvedShortHosts.Contains(shortHost))
                            {
                                skip = true;
                            }
                            else
                            {
                                seenResolvedShortHosts.Add(shortHost);
                            }
                        }
                    }

                    if (!skip)
                    {
                        filteredIpItems.Add(item);
                    }
                }

                HashSet<string> combinedKeys = new HashSet<string>(callerMap.Keys, StringComparer.OrdinalIgnoreCase);
                foreach (var k in ipMap.Keys) combinedKeys.Add(k);

                if (this.IsDisposed) return;
                try
                {
                    this.BeginInvoke((Action)(() =>
                    {
                        if (this.IsDisposed) return;
                        if (loadSeq != _accountLoadSeq) return;

                        _isAccountBusy = false;
                        UpdateProgressBarVisibility();

                        if (_selectedUser == null || !string.Equals(_selectedUser.SamAccountName, targetForForensics.SamAccountName, StringComparison.OrdinalIgnoreCase))
                        {
                            return;
                        }

                        // Merge newly retrieved targeted events on UI thread
                        foreach (var de in deepEvents)
                        {
                            if (!_selectedUser.Events.Exists(ev => ev.EventId == de.EventId && ev.RecordId == de.RecordId && ev.DomainController == de.DomainController))
                            {
                                _selectedUser.Events.Add(de);
                            }
                        }
                        _selectedUser.Events.Sort((a, b) => b.TimeCreated.CompareTo(a.TimeCreated));

                        CallerComputerItem prevComp = _lstCallerComputers.SelectedItem as CallerComputerItem;
                        CallerComputerItem prevIp = _lstNotableIPs.SelectedItem as CallerComputerItem;
                        string prevCompName = prevComp != null ? prevComp.ComputerName : null;
                        string prevIpName = prevIp != null ? prevIp.ComputerName : null;

                        // Populate Caller Computers & Notable IPs WITHOUT auto-selecting index 0 or running QUSER
                        _lstCallerComputers.SelectedIndexChanged -= CallerSelectionChanged;
                        _lstCallerComputers.BeginUpdate();
                        _lstCallerComputers.Items.Clear();
                        int restoreCompIdx = -1;
                        foreach (var cItem in callerMap.Values)
                        {
                            int idx = _lstCallerComputers.Items.Add(cItem);
                            if (prevCompName != null && string.Equals(cItem.ComputerName, prevCompName, StringComparison.OrdinalIgnoreCase))
                            {
                                restoreCompIdx = idx;
                            }
                        }
                        if (restoreCompIdx >= 0) _lstCallerComputers.SelectedIndex = restoreCompIdx;
                        else _lstCallerComputers.ClearSelected();
                        _lstCallerComputers.EndUpdate();
                        _lstCallerComputers.SelectedIndexChanged += CallerSelectionChanged;

                        _lstNotableIPs.SelectedIndexChanged -= NotableIpSelectionChanged;
                        _lstNotableIPs.BeginUpdate();
                        _lstNotableIPs.Items.Clear();
                        int restoreIpIdx = -1;
                        foreach (var ipItem in filteredIpItems)
                        {
                            int idx = _lstNotableIPs.Items.Add(ipItem);
                            if (prevIpName != null && string.Equals(ipItem.ComputerName, prevIpName, StringComparison.OrdinalIgnoreCase))
                            {
                                restoreIpIdx = idx;
                            }
                        }
                        if (restoreIpIdx >= 0) _lstNotableIPs.SelectedIndex = restoreIpIdx;
                        else _lstNotableIPs.ClearSelected();
                        _lstNotableIPs.EndUpdate();
                        _lstNotableIPs.SelectedIndexChanged += NotableIpSelectionChanged;

                        if (string.IsNullOrEmpty(_selectedComputer))
                        {
                            if (_lstCallerComputers.Items.Count > 0 || _lstNotableIPs.Items.Count > 0)
                            {
                                _rtbComputerDetails.Text = "Caller computers and notable client IPs loaded.\r\n\r\nClick any caller computer or notable IP above to inspect its Active Directory record and run QUSER for current sessions.";
                            }
                            else
                            {
                                _rtbComputerDetails.Text = "No caller computers or client IP addresses recorded for this account.\r\n(Some authentications like NTLM or direct LDAP queries may omit workstation names).";
                            }
                        }

                        RenderAccountDetails(_selectedUser, combinedKeys);

                        _statusLabel.Text = string.Format(
                            "Loaded {0} caller computer(s) and {1} notable IP(s) for {2}. Click a caller computer/IP to run QUSER.",
                            _lstCallerComputers.Items.Count,
                            _lstNotableIPs.Items.Count,
                            _selectedUser.SamAccountName);
                    }));
                }
                catch { }
            });
        }

        private List<LockoutEventItem> FetchTargetedForensicEventsList(UserRecord user, AuthSnapshot auth, int windowDays)
        {
            List<LockoutEventItem> deepEvents = new List<LockoutEventItem>();
            if (user == null) return deepEvents;
            string safeSam = DomainProfileManager.SanitizeXPathValue(user.SamAccountName);
            if (string.IsNullOrEmpty(safeSam)) return deepEvents;

            List<string> dcs = _discoveredDCs;
            if (dcs == null || dcs.Count == 0) return deepEvents;

            string rawDom = !string.IsNullOrEmpty(_domainName) ? _domainName : Environment.GetEnvironmentVariable("USERDNSDOMAIN");
            string safeDom = DomainProfileManager.SanitizeXPathValue(rawDom);

            string userTargetFilter;
            if (!string.IsNullOrEmpty(safeDom) && !safeDom.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
            {
                userTargetFilter = string.Format("EventData[Data[@Name='TargetUserName']='{0}' or Data[@Name='TargetUserName']='{0}@{1}' or Data[@Name='SamAccountName']='{0}']", safeSam, safeDom);
            }
            else
            {
                userTargetFilter = string.Format("EventData[Data[@Name='TargetUserName']='{0}' or Data[@Name='SamAccountName']='{0}']", safeSam);
            }

            long failureWindowMs = (long)Math.Max(1, windowDays) * 86400000L;
            long logonWindowMs = Math.Min(86400000L, failureWindowMs);
            string xpath = string.Format(
                "*[System[(((EventID=4625 or EventID=4771 or EventID=4740 or EventID=4776 or EventID=4767 or EventID=4724) and TimeCreated[timediff(@SystemTime) <= {1}]) or (EventID=4624 and TimeCreated[timediff(@SystemTime) <= {2}]))] and {0}]",
                userTargetFilter, failureWindowMs, logonWindowMs);

            object deepLock = new object();

            DomainProfileManager.RunBoundedParallel(dcs, 4, delegate(string dc)
            {
                List<LockoutEventItem> dcEvents = new List<LockoutEventItem>();
                try
                {
                    using (EventLogSession session = CreateEventLogSession(dc, auth))
                    {
                        EventLogQuery query = new EventLogQuery("Security", PathType.LogName, xpath);
                        query.ReverseDirection = true;
                        query.Session = session;

                        Stopwatch dcSw = Stopwatch.StartNew();
                        using (EventLogReader reader = new EventLogReader(query))
                        {
                            EventRecord record;
                            int count = 0;
                            while (count < 35 && (record = reader.ReadEvent(TimeSpan.FromSeconds(3))) != null)
                            {
                                using (record)
                                {
                                    if (dcSw.ElapsedMilliseconds > 3000) break;
                                    count++;
                                    int id = record.Id;
                                    string caller = null;
                                    string sourceIp = null;
                                    string logonType = null;
                                    string subStatus = null;
                                    string unlockedByVal = null;

                                    string xml = "";
                                    try { xml = record.ToXml() ?? ""; } catch { }

                                    if (id == 4625)
                                    {
                                        sourceIp = GetNamedEventDataFromXml(xml, "IpAddress");
                                        caller = GetNamedEventDataFromXml(xml, "WorkstationName");
                                        logonType = GetNamedEventDataFromXml(xml, "LogonType");
                                        subStatus = GetNamedEventDataFromXml(xml, "SubStatus");
                                        if (string.IsNullOrEmpty(subStatus)) subStatus = GetNamedEventDataFromXml(xml, "Status");
                                    }
                                    else if (id == 4771)
                                    {
                                        sourceIp = GetNamedEventDataFromXml(xml, "ClientAddress");
                                        if (string.IsNullOrEmpty(sourceIp)) sourceIp = GetNamedEventDataFromXml(xml, "IpAddress");
                                        subStatus = GetNamedEventDataFromXml(xml, "FailureCode");
                                        if (string.IsNullOrEmpty(subStatus)) subStatus = GetNamedEventDataFromXml(xml, "Status");
                                    }
                                    else if (id == 4624)
                                    {
                                        caller = GetNamedEventDataFromXml(xml, "WorkstationName");
                                        sourceIp = GetNamedEventDataFromXml(xml, "IpAddress");
                                        logonType = GetNamedEventDataFromXml(xml, "LogonType");
                                    }
                                    else if (id == 4740)
                                    {
                                        caller = GetNamedEventDataFromXml(xml, "TargetDomainName");
                                        subStatus = "Account Locked Out";
                                    }
                                    else if (id == 4776)
                                    {
                                        caller = GetNamedEventDataFromXml(xml, "Workstation");
                                        subStatus = GetNamedEventDataFromXml(xml, "Status");
                                        if (string.IsNullOrEmpty(subStatus)) subStatus = "Unknown Status";
                                    }
                                    else if (id == 4767)
                                    {
                                        unlockedByVal = GetNamedEventDataFromXml(xml, "SubjectUserName");
                                        subStatus = "Account Unlocked";
                                    }
                                    else if (id == 4724)
                                    {
                                        unlockedByVal = GetNamedEventDataFromXml(xml, "SubjectUserName");
                                        subStatus = "Administrator Password Reset";
                                    }

                                    if (!string.IsNullOrEmpty(sourceIp))
                                    {
                                        sourceIp = sourceIp.Replace("::ffff:", "").Trim();
                                        if (sourceIp == "-" || sourceIp == "127.0.0.1" || sourceIp == "::1") sourceIp = null;
                                    }
                                    if (!string.IsNullOrEmpty(caller))
                                    {
                                        caller = caller.Trim();
                                        if (caller == "-" || caller == "?") caller = null;
                                    }

                                    dcEvents.Add(new LockoutEventItem
                                    {
                                        TimeCreated = record.TimeCreated ?? DateTime.Now,
                                        EventId = id,
                                        CallerComputer = !string.IsNullOrEmpty(caller) ? NormalizeComputer(caller) : null,
                                        SourceIp = sourceIp,
                                        LogonType = DecodeLogonType(logonType),
                                        StatusOrCode = DecodeSubStatus(subStatus),
                                        UnlockedBy = unlockedByVal,
                                        DomainController = dc,
                                        RecordId = record.RecordId ?? 0
                                    });
                                }
                            }
                        }
                    }
                }
                catch { }

                if (dcEvents.Count > 0)
                {
                    lock (deepLock)
                    {
                        deepEvents.AddRange(dcEvents);
                    }
                }
            });

            return deepEvents;
        }

        private static string GetNamedEventDataFromXml(string xml, string dataName)
        {
            if (string.IsNullOrEmpty(xml) || string.IsNullOrEmpty(dataName)) return null;
            try
            {
                Match m = Regex.Match(xml, string.Format(@"<Data\s+Name=['""]{0}['""]>([^<]*)</Data>", Regex.Escape(dataName)), RegexOptions.IgnoreCase);
                if (m.Success) return WebUtility.HtmlDecode(m.Groups[1].Value).Trim();
            }
            catch { }
            return null;
        }

        private static Font GetMonospaceFont(float size)
        {
            try
            {
                Font f = new Font("Consolas", size, FontStyle.Regular);
                if (f.Name.Equals("Consolas", StringComparison.OrdinalIgnoreCase))
                    return f;
            }
            catch { }

            try
            {
                Font f = new Font("Lucida Console", size, FontStyle.Regular);
                if (f.Name.Equals("Lucida Console", StringComparison.OrdinalIgnoreCase))
                    return f;
            }
            catch { }

            return new Font(FontFamily.GenericMonospace, size, FontStyle.Regular);
        }

        private static string TruncateOrPad(string value, int length)
        {
            if (string.IsNullOrEmpty(value)) return new string(' ', length);
            if (value.Length > length)
            {
                if (length > 3)
                    return value.Substring(0, length - 2) + "..";
                return value.Substring(0, length);
            }
            return value.PadRight(length);
        }

        private void HighlightRichText(RichTextBox rtb, bool isDark)
        {
            if (rtb == null || string.IsNullOrEmpty(rtb.Text)) return;

            int originalSelectionStart = rtb.SelectionStart;
            int originalSelectionLength = rtb.SelectionLength;

            Color colHeader = isDark ? Color.FromArgb(56, 189, 248) : Color.FromArgb(30, 58, 138); // sky-400 / blue-900
            Color colLocked = isDark ? Color.FromArgb(248, 113, 113) : Color.FromArgb(220, 38, 38); // red-400 / red-600
            Color colUnlocked = isDark ? Color.FromArgb(52, 211, 153) : Color.FromArgb(22, 101, 52); // emerald-400 / emerald-800
            Color colWarning = isDark ? Color.FromArgb(251, 191, 36) : Color.FromArgb(194, 65, 12); // amber-400 / amber-700
            Color colMuted = isDark ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);

            rtb.SuspendLayout();
            try
            {
                string[] sectionKeywords = new string[] {
                    "[1] ACCOUNT SECURITY PROFILE",
                    "[2] ROOT CAUSE DIAGNOSIS",
                    "[3] CALLER COMPUTERS",
                    "[4] EVENT AUDIT LOG TIMELINE",
                    "CALLER COMPUTER NETWORK & DNS STATUS",
                    "ACTIVE DIRECTORY COMPUTER RECORD"
                };
                foreach (string kw in sectionKeywords)
                {
                    HighlightAllMatches(rtb, kw, colHeader, FontStyle.Bold);
                }

                HighlightAllMatches(rtb, "YES (CURRENTLY LOCKED)", colLocked, FontStyle.Bold);
                HighlightAllMatches(rtb, "NO (HISTORICAL RECORD)", colUnlocked, FontStyle.Bold);
                HighlightAllMatches(rtb, "4740 (ACCOUNT LOCKED)", colLocked, FontStyle.Bold);
                HighlightAllMatches(rtb, "4767 (ACCOUNT UNLOCKED)", colUnlocked, FontStyle.Bold);
                HighlightAllMatches(rtb, "4624 (SUCCESSFUL LOGON)", colUnlocked, FontStyle.Regular);
                HighlightAllMatches(rtb, "4625 (LOGON FAILURE)", colWarning, FontStyle.Regular);
                HighlightAllMatches(rtb, "4771 (KERBEROS PREAUTH)", colWarning, FontStyle.Regular);
                HighlightAllMatches(rtb, "4776 (NTLM VALIDATION)", colMuted, FontStyle.Regular);
                HighlightAllMatches(rtb, "4724 (ADMIN RESET)", colHeader, FontStyle.Regular);

                HighlightAllMatches(rtb, "0xC000006A (Bad Password)", colWarning, FontStyle.Bold);
                HighlightAllMatches(rtb, "0xC0000234 (Account Locked Out)", colLocked, FontStyle.Bold);

                rtb.Select(Math.Min(originalSelectionStart, rtb.TextLength), Math.Min(originalSelectionLength, Math.Max(0, rtb.TextLength - originalSelectionStart)));
                rtb.Select(0, 0);
            }
            finally
            {
                rtb.ResumeLayout();
            }
        }

        private void HighlightAllMatches(RichTextBox rtb, string searchStr, Color color, FontStyle style)
        {
            if (string.IsNullOrEmpty(searchStr)) return;
            int index = 0;
            while ((index = rtb.Find(searchStr, index, RichTextBoxFinds.None)) >= 0)
            {
                rtb.SelectionStart = index;
                rtb.SelectionLength = searchStr.Length;
                rtb.SelectionColor = color;
                if (style == FontStyle.Bold && _rtbBoldFont != null)
                {
                    try { rtb.SelectionFont = _rtbBoldFont; } catch { }
                }
                else if (style == FontStyle.Regular && _rtbRegularFont != null)
                {
                    try { rtb.SelectionFont = _rtbRegularFont; } catch { }
                }
                index += searchStr.Length;
            }
        }

        private void RenderAccountDetails(UserRecord u, IEnumerable<string> callers)
        {
            string callerStr = string.Join(", ", callers);
            bool isWifi = Regex.IsMatch(callerStr, "(?i)radius|nps|wifi|wireless") ||
                          u.Events.Exists(ev => Regex.IsMatch(ev.CallerComputer ?? "", "(?i)radius|nps|wifi"));
            bool isRdp = Regex.IsMatch(callerStr, "(?i)rdp|term|ts|gateway");
            bool isWorkstation = !string.IsNullOrEmpty(callerStr) && !isWifi && !isRdp;

            bool isRecentPasswordChange = u.PasswordLastSet.HasValue && (DateTime.Now - u.PasswordLastSet.Value).TotalHours <= 72;

            string rootCause;
            string remediation;

            bool isSharedOrKiosk = Regex.IsMatch(u.SamAccountName, "(?i)temp|guest|share|kiosk|contract|frontdesk") ||
                                   Regex.IsMatch(callerStr, "(?i)shared|kiosk|frontdesk|conf|multi|guest|terminal|pool");

            if (u.MustChangePasswordAtNextLogon)
            {
                rootCause = "[MUST CHANGE PASSWORD] User Must Change Password at Next Logon Active";
                remediation = "* WHAT OCCURRED:\r\n  The account is flagged in Active Directory with 'User must change password at next logon'. Non-interactive authentications (corporate 802.1X Wi-Fi, background mobile sync, mapped network drives, scheduled tasks) cannot prompt for password changes and fail immediately, rapidly exceeding the lockout threshold.\r\n\r\n* REMEDIATION ACTION PLAN:\r\n  1. Click 'RESET USER PASSWORD' in this tool to set a known password, or have the user log in interactively on a domain workstation.\r\n  2. Click 'UNLOCK SELECTED USER'.";
            }
            else if (isWifi)
            {
                rootCause = "[WIRELESS / RADIUS] Enterprise 802.1X Wireless Credential Loop (NPS / RADIUS Proxy)";
                remediation = string.Format(
                    "* WHAT OCCURRED (AUTHENTICATION PROXY):\r\n" +
                    "  The user recently updated their Active Directory password, but an endpoint (smartphone, tablet, personal laptop, or IoT device) is still attempting to connect to corporate 802.1X Wi-Fi using the PREVIOUS password.\r\n" +
                    "  Because Network Policy Server (NPS) acts as the RADIUS proxy between Wi-Fi Access Points and Active Directory, Domain Controllers record the NPS server ('{0}') as the caller in Event 4740/4771, masking the physical user device.\r\n\r\n" +
                    "* STEP-BY-STEP NPS / RADIUS TROUBLESHOOTING PLAYBOOK:\r\n" +
                    "  1. Log into your NPS server ('{0}') and open Event Viewer -> Windows Logs -> Security.\r\n" +
                    "  2. Filter for Event ID 6273 ('Network Policy Server discarded or denied an authentication request') matching user '{1}'.\r\n" +
                    "  3. Inspect 'Calling-Station-Id': This field contains the client's physical MAC address (e.g., 3C-22-FB-A1-09-E4).\r\n" +
                    "  4. Inspect 'Client-Friendly-Name' / 'NAS-Identifier': This specifies the exact Wireless Access Point or switch where the device is located.\r\n" +
                    "  5. Cross-reference the MAC address in your DHCP server leases or MDM (Intune/Jamf) to identify the physical device (e.g. employee iPhone, Android, or laptop).\r\n\r\n" +
                    "* REMEDIATION ACTION PLAN:\r\n" +
                    "  1. On the offending device: Open Wi-Fi settings -> Select organization Wi-Fi -> Tap 'Forget This Network' (or toggle Wi-Fi off).\r\n" +
                    "  2. In this tool: Click 'UNLOCK SELECTED USER'. The account will now remain unlocked.\r\n" +
                    "  3. On the device: Re-select the Wi-Fi network and enter the new domain password when prompted.",
                    callerStr, u.SamAccountName);
            }
            else if (isSharedOrKiosk)
            {
                rootCause = "[SHARED HOST SESSION] Stale Active or Disconnected Session on Multi-User Workstation";
                remediation = string.Format(
                    "* WHAT OCCURRED:\r\n  A user session was left active or disconnected on shared / multi-user computer '{0}'. When passwords are updated, expired, or rotated, background tasks and system processes in that lingering session continue attempting Kerberos ticket renewal or network share synchronization with expired credentials. This triggers repeated lockouts immediately after the account is unlocked.\r\n\r\n* REMEDIATION ACTION PLAN:\r\n  1. Select '{0}' in the middle column under Caller Computers.\r\n  2. Review the active and disconnected sessions displayed on the right panel via QUSER.\r\n  3. Select the stale user session and click 'LOG OFF USER SESSION', or click 'REBOOT CALLER COMPUTER' to cleanly restart the workstation.\r\n  4. Click 'UNLOCK SELECTED USER' once the session is terminated.",
                    callerStr);
            }
            else if (isRecentPasswordChange && isWorkstation)
            {
                rootCause = "[POSSIBLE STALE CREDENTIALS] Password Changed Recently While Devices Held Old Credentials";
                remediation = string.Format(
                    "* WHAT OCCURRED:\r\n  The user changed their Active Directory password {0:F1} hours ago ({1:yyyy-MM-dd HH:mm:ss}). Caller device '{2}' recorded failed authentication attempts shortly after this change.\r\n  This is consistent with a client submitting stale credentials. Check whether stored credentials in Windows Credential Manager, a mapped network drive, an email client, or a background scheduled task are involved.\r\n\r\n* REMEDIATION ACTION PLAN:\r\n  1. Log into or remote into '{2}'.\r\n  2. Open Start Menu -> Control Panel -> Credential Manager -> Windows Credentials.\r\n  3. Remove any saved credentials pointing to domain resources or intranet sites.\r\n  4. Run 'klist purge' in Command Prompt on the workstation to flush stale Kerberos tickets.\r\n  5. Click 'UNLOCK SELECTED USER' in this tool.",
                    (DateTime.Now - u.PasswordLastSet.Value).TotalHours,
                    u.PasswordLastSet.Value,
                    callerStr);
            }
            else if (isWorkstation)
            {
                rootCause = "[CREDENTIAL MANAGER] Expired Saved Credentials in Windows Credential Manager / Mapped Drive";
                remediation = string.Format(
                    "* WHAT OCCURRED:\r\n  Caller workstation '{0}' is holding outdated credentials saved in Windows Credential Manager or local application vaults (e.g., mapped network drives, shared printers, Outlook, Teams, or intranet web servers). In the background, network authentication attempts fail with STATUS_WRONG_PASSWORD (0xC000006A).\r\n\r\n* REMEDIATION ACTION PLAN:\r\n  1. Log into or remote into '{0}'.\r\n  2. Open Start Menu -> Control Panel -> Credential Manager -> Windows Credentials.\r\n  3. Under 'Windows Credentials' and 'Generic Credentials', locate and remove any stored entries pointing to domain resources.\r\n  4. If persistent, open an elevated command prompt on the workstation and run 'klist purge' to flush Kerberos ticket caches.\r\n  5. Click 'UNLOCK SELECTED USER' in this tool.",
                    callerStr);
            }
            else if (isRdp)
            {
                rootCause = "[REMOTE DESKTOP] Remote Desktop / Terminal Server Authentication";
                remediation = string.Format(
                    "* WHAT OCCURRED:\r\n  Lockout events originated from a Remote Desktop Host or Terminal Server ('{0}'). Stale disconnected sessions or saved credentials in an .rdp connection profile are submitting invalid credentials.\r\n\r\n* REMEDIATION ACTION PLAN:\r\n  1. Select '{0}' in the middle column.\r\n  2. Review active and disconnected sessions via QUSER on the right.\r\n  3. Log off any disconnected sessions for this user, then click 'UNLOCK SELECTED USER'.",
                    callerStr);
            }
            else
            {
                rootCause = "[BAD PASSWORD] Multiple Incorrect Password Attempts Exceeded Threshold";
                remediation = "* WHAT OCCURRED:\r\n  The user or an application exceeded the domain password lockout threshold. Review the Event audit timeline below for the reporting domain controller, caller workstation, client IP, and exact timestamps.\r\n\r\n* REMEDIATION ACTION PLAN:\r\n  1. Verify Caps Lock is turned off on the user's keyboard.\r\n  2. Click 'UNLOCK SELECTED USER'.\r\n  3. If the user does not remember their password, click 'RESET USER PASSWORD' to set a new temporary password.";
            }

            System.Text.StringBuilder sb = new System.Text.StringBuilder();

            // 1. Account Security Profile & Timestamps Table
            sb.AppendLine("========================================================================================");
            sb.AppendLine(" [1] ACCOUNT SECURITY PROFILE & AD ATTRIBUTES");
            sb.AppendLine("========================================================================================");
            sb.AppendLine("  FIELD                      | CURRENT AD VALUE");
            sb.AppendLine("-----------------------------+----------------------------------------------------------");
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Username", u.SamAccountName));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Display Name", u.DisplayName));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "UPN", string.IsNullOrEmpty(u.UserPrincipalName) ? u.SamAccountName : u.UserPrincipalName));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Email", string.IsNullOrEmpty(u.EmailAddress) ? "(not set)" : u.EmailAddress));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Department", string.IsNullOrEmpty(u.Department) ? "(not set)" : u.Department));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Title", string.IsNullOrEmpty(u.Title) ? "(not set)" : u.Title));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Account State", "Active / Enabled (Disabled accounts excluded)"));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "CURRENT LOCKOUT", u.IsCurrentlyLocked ? "YES (CURRENTLY LOCKED)" : "NO (HISTORICAL RECORD)"));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Bad Password Count", u.BadPasswordCount));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Last Bad Password Time", u.LastBadPasswordAttempt.HasValue ? u.LastBadPasswordAttempt.Value.ToString("yyyy-MM-dd HH:mm:ss") : "(not recorded)"));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Last Successful Logon", u.LastLogonTimestamp.HasValue ? u.LastLogonTimestamp.Value.ToString("yyyy-MM-dd HH:mm:ss") : "(not recorded)"));

            string pwdAgeStr;
            if (u.MustChangePasswordAtNextLogon)
            {
                pwdAgeStr = "MUST CHANGE PASSWORD AT NEXT LOGON (Immediate lockout hazard!)";
            }
            else if (u.PasswordLastSet.HasValue)
            {
                TimeSpan age = DateTime.Now - u.PasswordLastSet.Value;
                if (age.TotalHours < 24)
                    pwdAgeStr = string.Format("{0:yyyy-MM-dd HH:mm:ss} ({1:F1} hours ago - RECENT CHANGE)", u.PasswordLastSet.Value, age.TotalHours);
                else
                    pwdAgeStr = string.Format("{0:yyyy-MM-dd HH:mm:ss} ({1} days ago)", u.PasswordLastSet.Value, (int)age.TotalDays);
            }
            else
            {
                pwdAgeStr = "(not recorded)";
            }
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Password Last Changed", pwdAgeStr));

            string pwdExpStr = u.PasswordNeverExpires
                ? "Never (Password Never Expires enabled)"
                : (u.AccountExpires.HasValue ? string.Format("Account expires: {0:yyyy-MM-dd}", u.AccountExpires.Value) : "Subject to Active Directory Domain Policy");
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Password Expiry Status", pwdExpStr));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Account Expiration", u.AccountExpires.HasValue ? u.AccountExpires.Value.ToString("yyyy-MM-dd HH:mm:ss") : "Never"));

            string policyDesc = !string.IsNullOrEmpty(u.ResultantPSO)
                ? string.Format("Fine-Grained Password Policy (PSO: '{0}')", u.ResultantPSO)
                : "Default Domain Password Policy";
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Password Policy (PSO)", policyDesc));

            // Check for previous unlock events (Event 4767) vs Automatic Policy Timer Expiration (FGPP / Domain)
            LockoutEventItem latestUnlock = u.Events.Find(ev => ev.EventId == 4767);
            LockoutEventItem latestLockout = u.Events.Find(ev => ev.EventId == 4740);

            if (latestUnlock != null)
            {
                sb.AppendLine(string.Format("  {0,-26} | {1} ({2:yyyy-MM-dd HH:mm:ss} on DC {3})",
                    "Last Unlocked By",
                    string.IsNullOrEmpty(latestUnlock.UnlockedBy) ? "(Administrator not recorded)" : latestUnlock.UnlockedBy,
                    latestUnlock.TimeCreated,
                    latestUnlock.DomainController));
                sb.AppendLine(string.Format("  {0,-26} | {1}", "Unlock Resolution", "Manual Administrator Action (Security Event 4767)"));
            }
            else if (!u.IsCurrentlyLocked && latestLockout != null)
            {
                sb.AppendLine(string.Format("  {0,-26} | {1}", "Last Unlocked By", "(No 4767 unlock events in cached Security log)"));
                sb.AppendLine(string.Format("  {0,-26} | AUTOMATIC UNLOCK via {1} (Lockout duration timer expired)",
                    "Unlock Resolution",
                    !string.IsNullOrEmpty(u.ResultantPSO) ? ("FGPP '" + u.ResultantPSO + "'") : "Domain Policy"));
            }
            else
            {
                sb.AppendLine(string.Format("  {0,-26} | {1}", "Last Unlocked By", "(No 4767 unlock events in cached Security log)"));
            }

            // Post-Unlock Logon Status
            if (latestLockout != null)
            {
                LockoutEventItem postUnlockEvt = u.Events.Find(ev => ev.EventId == 4624 && ev.TimeCreated > latestLockout.TimeCreated);
                if (postUnlockEvt != null)
                {
                    sb.AppendLine(string.Format("  {0,-26} | YES - Domain logon confirmed at {1:yyyy-MM-dd HH:mm:ss} (DC Event 4624 on {2})", "Post-Unlock Logon", postUnlockEvt.TimeCreated, postUnlockEvt.DomainController));
                }
                else if (u.LastLogonTimestamp.HasValue && u.LastLogonTimestamp.Value > latestLockout.TimeCreated)
                {
                    sb.AppendLine(string.Format("  {0,-26} | Last replicated logon timestamp: {1:yyyy-MM-dd HH:mm:ss}", "Recent AD Activity", u.LastLogonTimestamp.Value));
                }
                else
                {
                    sb.AppendLine(string.Format("  {0,-26} | NO - No domain logons recorded since latest lockout ({1:yyyy-MM-dd HH:mm:ss})", "Post-Unlock Logon (AD)", latestLockout.TimeCreated));
                    sb.AppendLine(string.Format("  {0,-26} | [NOTE]: Screen unlocks validate locally via cached Kerberos TGT and", ""));
                    sb.AppendLine(string.Format("  {0,-26} | do not query DCs. AD lastLogonTimestamp replicates only every 9-14 days.", ""));
                }
            }

            int lockoutCount = 0;
            int unlockCount = 0;
            int failureCount = 0;
            int successCount = 0;
            int ntlmCount = 0;
            int resetCount = 0;
            foreach (var ev in u.Events)
            {
                if (ev.EventId == 4767) unlockCount++;
                else if (ev.EventId == 4740) lockoutCount++;
                else if (ev.EventId == 4625 || ev.EventId == 4771) failureCount++;
                else if (ev.EventId == 4624) successCount++;
                else if (ev.EventId == 4776) ntlmCount++;
                else if (ev.EventId == 4724) resetCount++;
            }
            sb.AppendLine("-----------------------------+----------------------------------------------------------");
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Lockout Events (4740)", lockoutCount));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Unlock Events (4767)", unlockCount));
            if (failureCount > 0)
                sb.AppendLine(string.Format("  {0,-26} | {1}", "Logon Failures (4625/4771)", failureCount));
            if (ntlmCount > 0)
                sb.AppendLine(string.Format("  {0,-26} | {1}", "NTLM Validations (4776)", ntlmCount));
            if (resetCount > 0)
                sb.AppendLine(string.Format("  {0,-26} | {1}", "Password Resets (4724)", resetCount));
            if (successCount > 0)
                sb.AppendLine(string.Format("  {0,-26} | {1}", "Successful Logons (4624)", successCount));
            sb.AppendLine("-----------------------------+----------------------------------------------------------");

            if (u.MemberOfGroups != null && u.MemberOfGroups.Count > 0)
            {
                sb.AppendLine(string.Format("  Primary Security Groups ({0}):", u.MemberOfGroups.Count));
                foreach (string grp in u.MemberOfGroups)
                {
                    sb.AppendLine(string.Format("    * {0}", grp));
                }
            }
            else
            {
                sb.AppendLine(string.Format("  {0,-26} | {1}", "Primary Security Groups", "(none or Domain Users)"));
            }
            sb.AppendLine();

            // 2. Root Cause Diagnosis & Action Plan
            sb.AppendLine("========================================================================================");
            sb.AppendLine(" [2] ROOT CAUSE DIAGNOSIS & REMEDIATION PLAN");
            sb.AppendLine("========================================================================================");
            sb.AppendLine("  LIKELY CAUSE:");
            sb.AppendLine("  " + rootCause);
            sb.AppendLine();
            sb.AppendLine("  REMEDIATION ACTION PLAN:");
            foreach (string rLine in remediation.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.None))
            {
                sb.AppendLine("  " + rLine);
            }
            sb.AppendLine();

            // 3. Caller Computers & Source Devices
            sb.AppendLine("========================================================================================");
            sb.AppendLine(" [3] CALLER COMPUTERS & SOURCE DEVICES");
            sb.AppendLine("========================================================================================");
            if (callers != null)
            {
                int cCount = 0;
                foreach (string c in callers)
                {
                    cCount++;
                    bool isIp = Regex.IsMatch(c, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");
                    if (isIp)
                        sb.AppendLine(string.Format("  * {0,-20} [Client Source IP - captured from Event 4625 / 4771]", c));
                    else
                        sb.AppendLine(string.Format("  * {0,-20} [Calling Hostname - reported in Event 4740 / 4625]", c));
                }
                if (cCount == 0) sb.AppendLine("  (None recorded in Security logs - authentications routed through domain controllers)");
            }
            else
            {
                sb.AppendLine("  (None recorded in Security logs - authentications routed through domain controllers)");
            }
            sb.AppendLine();

            // 4. Event Audit Log Timeline
            sb.AppendLine("========================================================================================");
            sb.AppendLine(" [4] EVENT AUDIT LOG TIMELINE (CHRONOLOGICAL FORENSIC EVENTS)");
            sb.AppendLine("========================================================================================");
            if (u.Events.Count == 0)
            {
                sb.AppendLine("  No recent 4740 lockout, 4767 unlock, or 4625/4776 failure events cached from online DCs.");
            }
            else
            {
                sb.AppendLine("  DATE & TIME         | EVENT ID & TYPE         | CALLER / IP / WORKSTATION | STATUS / RESULT / CODE         | DOMAIN CONTROLLER");
                sb.AppendLine("----------------------+-------------------------+---------------------------+--------------------------------+------------------------");

                foreach (var evt in u.Events)
                {
                    string dateStr = evt.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss");
                    string eventTypeStr = "";
                    string hostOrIpStr = "";
                    string statusStr = "";
                    string dcStr = evt.DomainController ?? "";

                    if (evt.EventId == 4767)
                    {
                        eventTypeStr = "4767 (ACCOUNT UNLOCKED)";
                        hostOrIpStr = !string.IsNullOrEmpty(evt.UnlockedBy) ? evt.UnlockedBy : "(Admin unrecorded)";
                        statusStr = string.Format("Unlocked manually (Rec:{0})", evt.RecordId);
                    }
                    else if (evt.EventId == 4740)
                    {
                        eventTypeStr = "4740 (ACCOUNT LOCKED)";
                        hostOrIpStr = !string.IsNullOrEmpty(evt.CallerComputer) ? evt.CallerComputer : "(Not recorded in 4740)";
                        statusStr = string.Format("Account Locked Out (Rec:{0})", evt.RecordId);
                    }
                    else if (evt.EventId == 4625)
                    {
                        eventTypeStr = "4625 (LOGON FAILURE)";
                        string ip = !string.IsNullOrEmpty(evt.SourceIp) ? evt.SourceIp : "";
                        string ws = !string.IsNullOrEmpty(evt.CallerComputer) ? evt.CallerComputer : "";
                        hostOrIpStr = !string.IsNullOrEmpty(ip) ? (ip + (!string.IsNullOrEmpty(ws) ? (" (" + ws + ")") : "")) : (!string.IsNullOrEmpty(ws) ? ws : "(IP not recorded)");
                        statusStr = !string.IsNullOrEmpty(evt.StatusOrCode) ? evt.StatusOrCode : "0xC000006A (Bad Password)";
                    }
                    else if (evt.EventId == 4771)
                    {
                        eventTypeStr = "4771 (KERBEROS PREAUTH)";
                        hostOrIpStr = !string.IsNullOrEmpty(evt.SourceIp) ? evt.SourceIp : "(IP not recorded)";
                        statusStr = !string.IsNullOrEmpty(evt.StatusOrCode) ? evt.StatusOrCode : "0x18 (Pre-Auth Failed)";
                    }
                    else if (evt.EventId == 4776)
                    {
                        eventTypeStr = "4776 (NTLM VALIDATION)";
                        hostOrIpStr = !string.IsNullOrEmpty(evt.CallerComputer) ? evt.CallerComputer : "(Workstation unrecorded)";
                        statusStr = !string.IsNullOrEmpty(evt.StatusOrCode) ? evt.StatusOrCode : "Validated";
                    }
                    else if (evt.EventId == 4724)
                    {
                        eventTypeStr = "4724 (ADMIN RESET)";
                        hostOrIpStr = !string.IsNullOrEmpty(evt.UnlockedBy) ? evt.UnlockedBy : "(Admin unrecorded)";
                        statusStr = string.Format("Password Reset by Admin (Rec:{0})", evt.RecordId);
                    }
                    else if (evt.EventId == 4624)
                    {
                        eventTypeStr = "4624 (SUCCESSFUL LOGON)";
                        string ip = !string.IsNullOrEmpty(evt.SourceIp) ? evt.SourceIp : "";
                        string ws = !string.IsNullOrEmpty(evt.CallerComputer) ? evt.CallerComputer : "";
                        hostOrIpStr = !string.IsNullOrEmpty(ws) ? (ws + (!string.IsNullOrEmpty(ip) ? (" (" + ip + ")") : "")) : (!string.IsNullOrEmpty(ip) ? ip : "(Interactive)");
                        statusStr = string.Format("Logon OK ({0})", !string.IsNullOrEmpty(evt.LogonType) ? evt.LogonType : "Interactive");
                    }

                    sb.AppendLine(string.Format("  {0,-19} | {1,-23} | {2,-25} | {3,-30} | {4}",
                        dateStr,
                        TruncateOrPad(eventTypeStr, 23),
                        TruncateOrPad(hostOrIpStr, 25),
                        TruncateOrPad(statusStr, 30),
                        dcStr));
                }
            }

            _rtbAccountDetails.Text = sb.ToString();
            HighlightRichText(_rtbAccountDetails, _isDarkMode);
        }

        // -------------------------------------------------------------
        // CALLER COMPUTER SELECTION & QUERY COMPUTER AD + QUSER
        // -------------------------------------------------------------
        // -------------------------------------------------------------
        // CALLER COMPUTER & NOTABLE IP SELECTION
        // -------------------------------------------------------------
        private void CallerSelectionChanged(object sender, EventArgs e)
        {
            if (_lstCallerComputers != null && _lstCallerComputers.SelectedItem != null)
            {
                if (_lstNotableIPs != null && _lstNotableIPs.SelectedIndex != -1)
                {
                    _lstNotableIPs.SelectedIndexChanged -= NotableIpSelectionChanged;
                    _lstNotableIPs.ClearSelected();
                    _lstNotableIPs.SelectedIndexChanged += NotableIpSelectionChanged;
                }

                CallerComputerItem compItem = _lstCallerComputers.SelectedItem as CallerComputerItem;
                if (compItem == null) return;

                _selectedComputer = compItem.ComputerName;
                _btnRebootComputer.Enabled = true;

                int clickSeq = ++_quserLoadSeq;
                List<string> fallbacks = new List<string>();
                if (!string.IsNullOrEmpty(_selectedComputer) &&
                    !_selectedComputer.Contains(".") &&
                    !Regex.IsMatch(_selectedComputer, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$") &&
                    !string.IsNullOrEmpty(_domainName) &&
                    !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase) &&
                    !Regex.IsMatch(_domainName.Trim(), @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
                {
                    fallbacks.Add(_selectedComputer.Trim().TrimEnd('$', '.') + "." + _domainName);
                }
                if (compItem.AssociatedIPs != null && compItem.AssociatedIPs.Count > 0)
                {
                    foreach (string assocIp in compItem.AssociatedIPs)
                    {
                        if (!string.IsNullOrEmpty(assocIp)) fallbacks.Add(assocIp);
                    }
                }
                RenderComputerAdDetails(_selectedComputer, clickSeq, fallbacks);
                QueryQUserAsync(_selectedComputer, clickSeq, fallbacks);
            }
        }

        private void NotableIpSelectionChanged(object sender, EventArgs e)
        {
            if (_lstNotableIPs != null && _lstNotableIPs.SelectedItem != null)
            {
                if (_lstCallerComputers != null && _lstCallerComputers.SelectedIndex != -1)
                {
                    _lstCallerComputers.SelectedIndexChanged -= CallerSelectionChanged;
                    _lstCallerComputers.ClearSelected();
                    _lstCallerComputers.SelectedIndexChanged += CallerSelectionChanged;
                }

                CallerComputerItem ipItem = _lstNotableIPs.SelectedItem as CallerComputerItem;
                if (ipItem == null) return;

                // Preserve full resolved FQDN for cross-domain/VPN RPC; fall back to short NetBIOS name and raw IP if needed
                string targetHost = ipItem.ComputerName;
                List<string> fallbacks = new List<string>();
                if (!string.IsNullOrEmpty(ipItem.ResolvedHostname) && !ipItem.ResolvedHostname.StartsWith("("))
                {
                    targetHost = ipItem.ResolvedHostname.Trim();
                    if (!string.Equals(targetHost, ipItem.ComputerName, StringComparison.OrdinalIgnoreCase))
                    {
                        fallbacks.Add(ipItem.ComputerName);
                    }
                    if (targetHost.Contains(".") && !Regex.IsMatch(targetHost, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
                    {
                        string shortHost = targetHost.Split('.')[0].Trim();
                        if (!string.IsNullOrEmpty(shortHost)) fallbacks.Add(shortHost);
                    }
                }

                _selectedComputer = targetHost;
                _btnRebootComputer.Enabled = true;

                int clickSeq = ++_quserLoadSeq;
                RenderComputerAdDetails(ipItem.ComputerName, clickSeq, fallbacks);
                QueryQUserAsync(_selectedComputer, clickSeq, fallbacks);
            }
        }

        private void RenderComputerAdDetails(string computerName, int detailSeq, IEnumerable<string> alternateTargets = null)
        {
            _rtbComputerDetails.Text = string.Format("Querying network status, DNS, and reverse PTR lookup for '{0}'...", computerName);

            AuthSnapshot auth = CaptureAuthSnapshot();
            List<string> associatedIps = null;
            if (_lstCallerComputers != null && _lstCallerComputers.SelectedItem != null)
            {
                CallerComputerItem curComp = _lstCallerComputers.SelectedItem as CallerComputerItem;
                if (curComp != null && curComp.AssociatedIPs != null && curComp.AssociatedIPs.Count > 0)
                {
                    associatedIps = new List<string>(curComp.AssociatedIPs);
                }
            }
            List<string> altTargetsCopy = alternateTargets != null ? new List<string>(alternateTargets) : new List<string>();

            ThreadPool.QueueUserWorkItem(state =>
            {
                if (this.IsDisposed || detailSeq != _quserLoadSeq) return;
                string infoText;
                try
                {
                    string targetHost = computerName;
                    if (targetHost.StartsWith("IP: ", StringComparison.OrdinalIgnoreCase))
                        targetHost = targetHost.Substring(4).Trim();

                    string resolvedHostname = "(Resolving reverse DNS...)";
                    string resolvedIp = "(Resolving...)";
                    string pingStatus = "Unknown";
                    bool isIpInput = Regex.IsMatch(targetHost, @"^\d+\.\d+\.\d+\.\d+$");
                    string preferredReachableHost = targetHost;

                    // 1. Reverse DNS / Forward DNS resolution (try FQDN/associated aliases on non-domain PCs too)
                    try
                    {
                        IPAddress addr;
                        if (IPAddress.TryParse(targetHost, out addr))
                        {
                            resolvedIp = targetHost;
                            string ptrHost = ResolvePtrWithTimeout(targetHost, 1500);
                            resolvedHostname = !string.IsNullOrEmpty(ptrHost)
                                ? ptrHost
                                : "(No PTR hostname record registered in DNS)";
                        }
                        else
                        {
                            resolvedHostname = targetHost;
                            IPHostEntry host = null;
                            try { host = Dns.GetHostEntry(targetHost); } catch { host = null; }
                            if (host == null)
                            {
                                foreach (string alt in altTargetsCopy)
                                {
                                    if (string.IsNullOrEmpty(alt) || Regex.IsMatch(alt, @"^\d+\.\d+\.\d+\.\d+$")) continue;
                                    try
                                    {
                                        host = Dns.GetHostEntry(alt);
                                        if (host != null)
                                        {
                                            resolvedHostname = alt;
                                            preferredReachableHost = alt;
                                            break;
                                        }
                                    }
                                    catch { }
                                }
                            }
                            if (host != null)
                            {
                                List<string> ips = new List<string>();
                                foreach (IPAddress ip in host.AddressList)
                                {
                                    if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                                        ips.Add(ip.ToString());
                                }
                                resolvedIp = ips.Count > 0 ? string.Join(", ", ips.ToArray()) : "(No IPv4 registered)";
                            }
                            else if (associatedIps != null && associatedIps.Count > 0)
                            {
                                resolvedIp = string.Join(", ", associatedIps.ToArray()) + " (from Event Log)";
                                preferredReachableHost = associatedIps[0];
                            }
                            else
                            {
                                resolvedIp = "Unresolved (Not found in DNS)";
                            }
                        }
                    }
                    catch
                    {
                        if (isIpInput)
                        {
                            resolvedHostname = "(Reverse DNS lookup failed)";
                            resolvedIp = targetHost;
                        }
                        else
                        {
                            resolvedHostname = targetHost;
                            resolvedIp = "Unresolved (Not found in DNS)";
                        }
                    }

                    // 2. Fast Ping Test (1000ms timeout) against primary target or reachable FQDN/IP alias
                    try
                    {
                        List<string> pingTargets = new List<string>();
                        if (!string.IsNullOrEmpty(preferredReachableHost)) pingTargets.Add(preferredReachableHost);
                        if (!pingTargets.Contains(targetHost)) pingTargets.Add(targetHost);
                        foreach (string alt in altTargetsCopy)
                        {
                            if (!string.IsNullOrEmpty(alt) && !pingTargets.Contains(alt)) pingTargets.Add(alt);
                        }

                        using (Ping p = new Ping())
                        {
                            PingReply bestReply = null;
                            string pingedHost = targetHost;
                            for (int pi = 0; pi < Math.Min(2, pingTargets.Count); pi++)
                            {
                                try
                                {
                                    PingReply reply = p.Send(pingTargets[pi], 900);
                                    bestReply = reply;
                                    pingedHost = pingTargets[pi];
                                    if (reply.Status == IPStatus.Success) break;
                                }
                                catch { }
                            }
                            if (bestReply != null && bestReply.Status == IPStatus.Success)
                            {
                                pingStatus = string.Format("ONLINE ({0}, Ping: {1} ms)", pingedHost, bestReply.RoundtripTime);
                            }
                            else if (bestReply != null)
                            {
                                pingStatus = string.Format("OFFLINE / UNREACHABLE ({0})", bestReply.Status);
                            }
                            else
                            {
                                pingStatus = "OFFLINE / UNREACHABLE (Host unreachable or ICMP blocked by firewall)";
                            }
                        }
                    }
                    catch
                    {
                        pingStatus = "OFFLINE / UNREACHABLE (Host unreachable or ICMP blocked by firewall)";
                    }

                    if (this.IsDisposed || detailSeq != _quserLoadSeq) return;

                    // 3. Active Directory Computer Object Inspection (Classification & Operating System)
                    string adComputerInfo = "";
                    bool foundInAd = false;
                    string compLookupName = isIpInput
                        ? (!string.IsNullOrEmpty(resolvedHostname) && !resolvedHostname.StartsWith("(") && resolvedHostname.Contains(".") ? resolvedHostname.Split('.')[0] : resolvedHostname)
                        : (targetHost.Contains(".") ? targetHost.Split('.')[0] : targetHost);

                    if (!string.IsNullOrEmpty(compLookupName) && !Regex.IsMatch(compLookupName, @"^\d+\.\d+\.\d+\.\d+$") && !compLookupName.StartsWith("("))
                    {
                        try
                        {
                            string adDomain = !string.IsNullOrEmpty(_domainName) && !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                                ? _domainName
                                : (!string.IsNullOrEmpty(auth.CustomDomain) ? auth.CustomDomain : Environment.GetEnvironmentVariable("USERDNSDOMAIN"));
                            using (DirectoryEntry root = CreateLdapRootEntry(adDomain, auth))
                            using (DirectorySearcher searcher = new DirectorySearcher(root) { ReferralChasing = ReferralChasingOption.None })
                            {
                                searcher.Filter = string.Format("(&(objectCategory=computer)(sAMAccountName={0}$))", DomainProfileManager.EscapeLdapFilterValue(compLookupName));
                                searcher.PropertiesToLoad.Add("operatingSystem");
                                searcher.PropertiesToLoad.Add("operatingSystemVersion");
                                searcher.PropertiesToLoad.Add("description");
                                searcher.PropertiesToLoad.Add("distinguishedName");
                                searcher.SearchScope = SearchScope.Subtree;
                                searcher.ClientTimeout = TimeSpan.FromSeconds(2);
                                searcher.ServerTimeLimit = TimeSpan.FromSeconds(2);

                                SearchResult sr = searcher.FindOne();
                                if (sr != null)
                                {
                                    foundInAd = true;
                                    string os = sr.Properties.Contains("operatingSystem") && sr.Properties["operatingSystem"].Count > 0 ? sr.Properties["operatingSystem"][0].ToString() : "Windows (Unknown Version)";
                                    string osVer = sr.Properties.Contains("operatingSystemVersion") && sr.Properties["operatingSystemVersion"].Count > 0 ? sr.Properties["operatingSystemVersion"][0].ToString() : "";
                                    string desc = sr.Properties.Contains("description") && sr.Properties["description"].Count > 0 ? sr.Properties["description"][0].ToString() : "(None)";
                                    string dn = sr.Properties.Contains("distinguishedName") && sr.Properties["distinguishedName"].Count > 0 ? sr.Properties["distinguishedName"][0].ToString() : "";

                                    bool isServer = Regex.IsMatch(os, "(?i)server");
                                    string deviceCategory = isServer ? "Windows Server" : "Windows Workstation / Client";

                                    string ouPath = "(Domain Root)";
                                    int firstOu = dn.IndexOf("OU=", StringComparison.OrdinalIgnoreCase);
                                    if (firstOu >= 0)
                                    {
                                        ouPath = dn.Substring(firstOu);
                                    }

                                    adComputerInfo = string.Format(
                                        "\r\n\r\n========================================================================================\r\n" +
                                        " ACTIVE DIRECTORY COMPUTER RECORD\r\n" +
                                        "========================================================================================\r\n" +
                                        "  FIELD                      | VALUE\r\n" +
                                        "-----------------------------+----------------------------------------------------------\r\n" +
                                        "  {0,-26} | {1}\r\n" +
                                        "  {2,-26} | {3} {4}\r\n" +
                                        "  {5,-26} | {6}\r\n" +
                                        "  {7,-26} | {8}\r\n" +
                                        "-----------------------------+----------------------------------------------------------",
                                        "Device Classification", deviceCategory,
                                        "Operating System", os, osVer,
                                        "Organizational Unit", ouPath,
                                        "Description", desc);
                                }
                                else
                                {
                                    adComputerInfo =
                                        "\r\n\r\n========================================================================================\r\n" +
                                        " ACTIVE DIRECTORY COMPUTER RECORD\r\n" +
                                        "========================================================================================\r\n" +
                                        "  FIELD                      | VALUE\r\n" +
                                        "-----------------------------+----------------------------------------------------------\r\n" +
                                        "  AD Computer Object         | Not found in Active Directory\r\n" +
                                        "  Device Classification      | Non-domain endpoint (Linux, Chromebook, mobile, or appliance)\r\n" +
                                        "-----------------------------+----------------------------------------------------------";
                                }
                            }
                        }
                        catch { }
                    }

                    string infrastructureNote = (isIpInput && !foundInAd)
                        ? "\r\n\r\n[IP TARGET NOTICE]:\r\n  QUSER remote session query is still attempted in the right panel if Windows RPC is reachable on this IP."
                        : "\r\n\r\nActive and disconnected user sessions on this machine are queried in the right panel via QUSER.";

                    string associatedIpLine = "";
                    if (associatedIps != null && associatedIps.Count > 0)
                    {
                        associatedIpLine = string.Format("\r\n  {0,-26} | {1}", "Associated Client IPs", string.Join(", ", associatedIps.ToArray()));
                    }

                    infoText = string.Format(
                        "========================================================================================\r\n" +
                        " CALLER COMPUTER NETWORK & DNS STATUS\r\n" +
                        "========================================================================================\r\n" +
                        "  FIELD                      | VALUE\r\n" +
                        "-----------------------------+----------------------------------------------------------\r\n" +
                        "  {0,-26} | {1}\r\n" +
                        "  {2,-26} | {3}\r\n" +
                        "  {4,-26} | {5}{6}\r\n" +
                        "  {7,-26} | {8}\r\n" +
                        "-----------------------------+----------------------------------------------------------" +
                        "{9}{10}",
                        "Selected Target", computerName,
                        "Resolved Hostname", resolvedHostname,
                        "Resolved IPv4", resolvedIp,
                        associatedIpLine,
                        "Network Reachability", pingStatus,
                        infrastructureNote,
                        adComputerInfo);
                }
                catch (Exception ex)
                {
                    infoText = string.Format("Computer: {0}\r\n\r\nNotice: {1}", computerName, ex.Message);
                }

                if (this.IsDisposed || detailSeq != _quserLoadSeq) return;
                try
                {
                    this.BeginInvoke((Action)(() =>
                    {
                        if (this.IsDisposed || detailSeq != _quserLoadSeq) return;
                        _rtbComputerDetails.Text = infoText;
                        HighlightRichText(_rtbComputerDetails, _isDarkMode);
                    }));
                }
                catch { }
            });
        }

        // -------------------------------------------------------------
        // QUERY SESSIONS VIA QUSER (WITH 10-SECOND RPC TIMEOUT & FALLBACK)
        // -------------------------------------------------------------
        private static string ResolveSystemToolPath(string exeName)
        {
            try
            {
                if (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess)
                {
                    string sysNative = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Sysnative");
                    string nativePath = Path.Combine(sysNative, exeName);
                    if (File.Exists(nativePath)) return nativePath;
                }
            }
            catch { }
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exeName);
        }

        private static string CleanQUserTarget(string rawTarget)
        {
            if (string.IsNullOrEmpty(rawTarget)) return "";
            string clean = rawTarget.Trim();
            if (clean.StartsWith("IP: ", StringComparison.OrdinalIgnoreCase))
            {
                clean = clean.Substring(4).Trim();
            }
            if (clean.StartsWith("\\\\"))
            {
                clean = clean.Substring(2).Trim();
            }
            clean = clean.TrimEnd('$', '.');
            return clean;
        }

        private static bool IsLocalMachineTarget(string target)
        {
            if (string.IsNullOrEmpty(target)) return false;
            string localShort = Environment.MachineName ?? "";
            if (string.Equals(target, "localhost", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target, "127.0.0.1", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (string.Equals(target, localShort, StringComparison.OrdinalIgnoreCase)) return true;
            try
            {
                string primarySuffix = IPGlobalProperties.GetIPGlobalProperties().DomainName;
                return !string.IsNullOrEmpty(primarySuffix) &&
                    string.Equals(target, localShort + "." + primarySuffix, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static bool IsQUserAccessDenied(string errorText)
        {
            if (string.IsNullOrEmpty(errorText)) return false;
            return errorText.IndexOf("Access is denied", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   errorText.IndexOf("Error 5", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   errorText.IndexOf("Error [5]", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsQUserTimeoutOrRpcUnavailable(string errorText)
        {
            if (string.IsNullOrEmpty(errorText)) return false;
            return errorText.IndexOf("timed out", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   errorText.IndexOf("Error 1722", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   errorText.IndexOf("Error [1722]", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   errorText.IndexOf("RPC server is unavailable", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   errorText.IndexOf("network path was not found", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsSameWindowsUser(AuthSnapshot auth)
        {
            if (auth == null || !auth.UseCustomCredentials || string.IsNullOrEmpty(auth.CustomUsername)) return true;
            string curUser = Environment.UserName ?? "";
            string curDom = Environment.UserDomainName ?? "";
            string u = auth.CustomUsername.Trim();
            string d = auth.CustomDomain ?? "";
            if (u.Contains("\\"))
            {
                string[] p = u.Split(new char[] { '\\' }, 2);
                d = p[0];
                u = p[1];
            }
            else if (u.Contains("@"))
            {
                string[] p = u.Split(new char[] { '@' }, 2);
                u = p[0];
                d = p[1];
            }
            if (!string.Equals(u, curUser, StringComparison.OrdinalIgnoreCase)) return false;
            if (string.IsNullOrEmpty(d) || string.IsNullOrEmpty(curDom)) return false;
            return DomainProfileManager.DomainsMatch(d, curDom);
        }

        private const uint RESOURCETYPE_ANY = 0x00000000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct NETRESOURCE
        {
            public int dwScope;
            public uint dwType;
            public int dwDisplayType;
            public int dwUsage;
            public string lpLocalName;
            public string lpRemoteName;
            public string lpComment;
            public string lpProvider;
        }

        [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
        private static extern int WNetAddConnection2W(ref NETRESOURCE lpNetResource, string lpPassword, string lpUserName, int dwFlags);

        [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
        private static extern int WNetCancelConnection2W(string lpName, int dwFlags, bool fForce);

        private static void ParseCredDomainAndUser(AuthSnapshot auth, out string dom, out string user)
        {
            dom = auth != null ? (auth.CustomDomain ?? "").Trim() : "";
            user = auth != null && auth.CustomUsername != null ? auth.CustomUsername.Trim() : "";
            bool explicitDomainInUser = false;
            if (user.Contains("\\"))
            {
                string[] parts = user.Split(new char[] { '\\' }, 2);
                dom = parts[0];
                user = parts[1];
                explicitDomainInUser = true;
            }
            else if (user.Contains("@"))
            {
                dom = null;
                return;
            }

            if (!explicitDomainInUser && auth != null && !string.IsNullOrEmpty(auth.ResolvedDomain) &&
                !auth.ResolvedDomain.Equals("Unknown", StringComparison.OrdinalIgnoreCase) &&
                !Regex.IsMatch(auth.ResolvedDomain.Trim(), @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
            {
                bool domIsIp = !string.IsNullOrEmpty(dom) && Regex.IsMatch(dom, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");
                if (string.IsNullOrEmpty(dom) || domIsIp || !DomainProfileManager.DomainsMatch(dom, auth.ResolvedDomain))
                {
                    dom = auth.ResolvedDomain.Trim();
                }
            }

            if (string.IsNullOrEmpty(dom)) dom = Environment.UserDomainName;
        }

        private static string ExtractTargetHostFromArgs(string arguments)
        {
            if (string.IsNullOrEmpty(arguments)) return null;
            Match mSrv = Regex.Match(arguments, @"(?i)/server:([^\s""]+)");
            if (mSrv.Success) return CleanQUserTarget(mSrv.Groups[1].Value);
            Match mMach = Regex.Match(arguments, @"(?i)/m\s+\\\\([^\s""]+)");
            if (mMach.Success) return CleanQUserTarget(mMach.Groups[1].Value);
            return null;
        }


        private static bool ExecuteProcessDirect(string exePath, string arguments, int timeoutMs, out int exitCode, out string stdout, out string stderr, out string startError, out bool timedOut)
        {
            exitCode = -1;
            stdout = "";
            stderr = "";
            startError = null;
            timedOut = false;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = exePath;
                psi.Arguments = arguments ?? "";
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);

                StringBuilder outSb = new StringBuilder();
                StringBuilder errSb = new StringBuilder();
                using (ManualResetEvent outDone = new ManualResetEvent(false))
                using (ManualResetEvent errDone = new ManualResetEvent(false))
                using (Process proc = Process.Start(psi))
                {
                    if (proc == null)
                    {
                        startError = "Failed to start " + Path.GetFileName(exePath) + ".";
                        return false;
                    }

                    proc.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data == null)
                        {
                            try { outDone.Set(); } catch { }
                            return;
                        }
                        lock (outSb) { outSb.AppendLine(e.Data); }
                    };
                    proc.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data == null)
                        {
                            try { errDone.Set(); } catch { }
                            return;
                        }
                        lock (errSb) { errSb.AppendLine(e.Data); }
                    };
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();

                    if (!proc.WaitForExit(timeoutMs))
                    {
                        timedOut = true;
                        try { proc.CancelOutputRead(); } catch { }
                        try { proc.CancelErrorRead(); } catch { }
                        try { proc.Kill(); } catch { }
                        startError = string.Format("{0} timed out after {1}s. Host may be offline or firewall/RPC is blocking remote session queries.", Path.GetFileName(exePath).ToUpperInvariant(), Math.Max(1, timeoutMs / 1000));
                        return false;
                    }

                    if (!outDone.WaitOne(1000) || !errDone.WaitOne(1000))
                    {
                        startError = "The utility exited, but its output could not be collected. Check the target before retrying.";
                        return false;
                    }
                    exitCode = proc.ExitCode;

                    lock (outSb) { stdout = outSb.ToString(); }
                    lock (errSb) { stderr = errSb.ToString().Trim(); }
                    return true;
                }
            }
            catch (Exception ex)
            {
                startError = ex.Message;
                return false;
            }
        }

        private static bool ExecuteProcessViaWNetIpc(string exePath, string arguments, string targetHost, AuthSnapshot explicitAuth, int timeoutMs, out int exitCode, out string stdout, out string stderr, out string startError, out bool timedOut)
        {
            exitCode = -1;
            stdout = "";
            stderr = "";
            startError = null;
            timedOut = false;

            string ipcPath = "\\\\" + targetHost + "\\IPC$";
            string dom;
            string user;
            ParseCredDomainAndUser(explicitAuth, out dom, out user);
            string fullUser = !string.IsNullOrEmpty(dom) ? (dom + "\\" + user) : user;

            bool opened = false;
            try
            {
                NETRESOURCE nr = new NETRESOURCE();
                nr.dwType = RESOURCETYPE_ANY;
                nr.lpRemoteName = ipcPath;

                int wnetErr = WNetAddConnection2W(ref nr, explicitAuth.CustomPassword, fullUser, 0);
                if (wnetErr == 1219)
                {
                    WNetCancelConnection2W(ipcPath, 0, true);
                    wnetErr = WNetAddConnection2W(ref nr, explicitAuth.CustomPassword, fullUser, 0);
                }

                if (wnetErr == 0)
                {
                    opened = true;
                }
                else
                {
                    string winMsg = new Win32Exception(wnetErr).Message;
                    startError = (wnetErr == 1326 || wnetErr == 1909)
                        ? string.Format("{0} (Error {1})", winMsg, wnetErr)
                        : ((wnetErr == 5 || wnetErr == 1722)
                            ? string.Format("{0} (Error [{1}])", winMsg, wnetErr)
                            : string.Format("{0} (Win32 code {1})", winMsg, wnetErr));
                    return false;
                }

                return ExecuteProcessDirect(exePath, arguments, timeoutMs, out exitCode, out stdout, out stderr, out startError, out timedOut);
            }
            finally
            {
                if (opened)
                {
                    try { WNetCancelConnection2W(ipcPath, 0, true); } catch { }
                }
            }
        }

        private static bool ExecuteProcessWithCapture(string exePath, string arguments, AuthSnapshot explicitAuth, int timeoutMs, out int exitCode, out string stdout, out string stderr, out string startError)
        {
            exitCode = -1;
            stdout = "";
            stderr = "";
            startError = null;
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath))
            {
                startError = "System utility not found: " + (exePath ?? "(null)");
                return false;
            }

            bool timedOut;
            if (explicitAuth != null && explicitAuth.UseCustomCredentials)
            {
                if (string.IsNullOrEmpty(explicitAuth.CustomUsername) || string.IsNullOrEmpty(explicitAuth.CustomPassword))
                {
                    startError = "The selected profile requires a username and password.";
                    return false;
                }

                string targetHost = ExtractTargetHostFromArgs(arguments);
                if (!string.IsNullOrEmpty(targetHost) && !IsLocalMachineTarget(targetHost))
                {
                    return ExecuteProcessViaWNetIpc(exePath, arguments, targetHost, explicitAuth, timeoutMs, out exitCode, out stdout, out stderr, out startError, out timedOut);
                }
            }

            return ExecuteProcessDirect(exePath, arguments, timeoutMs, out exitCode, out stdout, out stderr, out startError, out timedOut);
        }

        private static bool TryExecuteQUser(string quserExe, string hostTarget, string targetAccount, bool queryLocalDirect, AuthSnapshot explicitAuth, out List<QUserSessionItem> sessions, out string errText, out string diagNote)
        {
            sessions = new List<QUserSessionItem>();
            errText = null;
            diagNote = null;

            int exitCode;
            string output;
            string stderr;
            string startErr;
            string args = queryLocalDirect ? "" : ("/server:" + hostTarget);
            if (!ExecuteProcessWithCapture(quserExe, args, explicitAuth, 2500, out exitCode, out output, out stderr, out startErr))
            {
                errText = startErr;
                return false;
            }

            string combined = (output ?? "") + "\r\n" + (stderr ?? "");
            if (Regex.IsMatch(combined, "(?i)no user exists|no session exists|there are no users"))
            {
                diagNote = "QUSER: No User exists";
                return true;
            }

            int nonHeaderLines = 0;
            string firstUnparsed = null;
            if (!string.IsNullOrWhiteSpace(output))
            {
                string[] lines = output.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                foreach (string line in lines)
                {
                    string trimmed = line.Trim();
                    if (string.IsNullOrEmpty(trimmed)) continue;
                    if (trimmed.StartsWith("USERNAME", StringComparison.OrdinalIgnoreCase)) continue;
                    if (trimmed.StartsWith(">")) trimmed = trimmed.Substring(1).Trim();
                    nonHeaderLines++;

                    Match m = Regex.Match(trimmed,
                        @"^(?<user>\S+)\s+(?:(?<sess>[^\s0-9]\S*)\s+)?(?<id>[0-9]+)\s+(?<state>\S+)\s+(?<idle>\S+)\s+(?<logon>.+)$");
                    if (m.Success)
                    {
                        string uName = m.Groups["user"].Value;
                        string cleanQUser = uName.Contains("\\") ? uName.Substring(uName.LastIndexOf('\\') + 1) : uName;
                        bool isTarget = !string.IsNullOrEmpty(targetAccount) &&
                            (string.Equals(uName, targetAccount, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(cleanQUser, targetAccount, StringComparison.OrdinalIgnoreCase));

                        sessions.Add(new QUserSessionItem
                        {
                            UserName = uName,
                            SessionName = m.Groups["sess"].Value,
                            SessionId = m.Groups["id"].Value,
                            State = m.Groups["state"].Value,
                            IdleTime = m.Groups["idle"].Value,
                            LogonTime = m.Groups["logon"].Value.Trim(),
                            LiveHost = hostTarget,
                            QuerySource = "quser",
                            IsTargetUser = isTarget
                        });
                    }
                    else if (firstUnparsed == null)
                    {
                        firstUnparsed = trimmed;
                    }
                }
            }

            if (sessions.Count > 0 && exitCode == 0 && string.IsNullOrWhiteSpace(stderr))
            {
                return true;
            }

            if (exitCode != 0 || !string.IsNullOrWhiteSpace(stderr))
            {
                string rawErr = !string.IsNullOrWhiteSpace(stderr)
                    ? stderr
                    : (!string.IsNullOrWhiteSpace(output) ? output : string.Format("quser.exe exited with code {0}.", exitCode));
                errText = Regex.Replace(rawErr, @"\s+", " ").Trim();
                return false;
            }

            if (nonHeaderLines > 0 && !string.IsNullOrEmpty(firstUnparsed))
            {
                errText = "QUSER output format unrecognized: " + firstUnparsed;
                return false;
            }

            errText = string.Format("QUSER returned empty output (ExitCode {0}).", exitCode);
            return false;
        }

        private static bool TryExecuteQWinsta(string qwinstaExe, string hostTarget, string targetAccount, bool queryLocalDirect, AuthSnapshot explicitAuth, out List<QUserSessionItem> sessions, out int systemSessionCount, out string errText)
        {
            sessions = new List<QUserSessionItem>();
            systemSessionCount = 0;
            errText = null;

            int exitCode;
            string output;
            string stderr;
            string startErr;
            string args = queryLocalDirect ? "" : ("/server:" + hostTarget);
            if (!ExecuteProcessWithCapture(qwinstaExe, args, explicitAuth, 2500, out exitCode, out output, out stderr, out startErr))
            {
                errText = startErr;
                return false;
            }

            if (!string.IsNullOrWhiteSpace(output))
            {
                string[] lines = output.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                foreach (string line in lines)
                {
                    string trimmed = line.Trim();
                    if (string.IsNullOrEmpty(trimmed)) continue;
                    if (trimmed.StartsWith("SESSIONNAME", StringComparison.OrdinalIgnoreCase)) continue;
                    if (trimmed.StartsWith(">")) trimmed = trimmed.Substring(1).Trim();

                    Match m = Regex.Match(trimmed, @"^\s*(?:(?<first>\S+)\s+)?(?<second>\S+)\s+(?<id>\d+)\s+(?<state>\S+)(?:\s+(?<rest>.*))?$");
                    if (!m.Success) continue;

                    string first = m.Groups["first"].Value;
                    string second = m.Groups["second"].Value;
                    string sid = m.Groups["id"].Value;
                    string stateVal = m.Groups["state"].Value;

                    string sessName;
                    string uName;
                    if (!string.IsNullOrEmpty(first))
                    {
                        sessName = first;
                        uName = second;
                    }
                    else
                    {
                        string low = second.ToLowerInvariant();
                        if (low == "services" || low == "console" || low.StartsWith("rdp-tcp") || low.StartsWith("ica-tcp") || low.StartsWith("rdp-sxs"))
                        {
                            systemSessionCount++;
                            continue;
                        }
                        sessName = "";
                        uName = second;
                    }

                    string cleanQUser = uName.Contains("\\") ? uName.Substring(uName.LastIndexOf('\\') + 1) : uName;
                    bool isTarget = !string.IsNullOrEmpty(targetAccount) &&
                        (string.Equals(uName, targetAccount, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(cleanQUser, targetAccount, StringComparison.OrdinalIgnoreCase));

                    sessions.Add(new QUserSessionItem
                    {
                        UserName = uName,
                        SessionName = sessName,
                        SessionId = sid,
                        State = stateVal,
                        IdleTime = "-",
                        LogonTime = "(Detected via qwinsta)",
                        LiveHost = hostTarget,
                        QuerySource = "qwinsta",
                        IsTargetUser = isTarget
                    });
                }
            }

            if (sessions.Count > 0 || systemSessionCount > 0)
            {
                return true;
            }

            if (exitCode != 0 || !string.IsNullOrWhiteSpace(stderr))
            {
                string rawErr = !string.IsNullOrWhiteSpace(stderr)
                    ? stderr
                    : (!string.IsNullOrWhiteSpace(output) ? output : string.Format("qwinsta.exe exited with code {0}.", exitCode));
                errText = Regex.Replace(rawErr, @"\s+", " ").Trim();
            }
            return false;
        }

        private bool TryQuerySessionsFromEventLog(string targetServer, string targetAccount, AuthSnapshot auth, out List<QUserSessionItem> sessions, out string diagNote)
        {
            sessions = new List<QUserSessionItem>();
            diagNote = null;
            SessionAuthentication[] authModes = (auth != null && auth.UseCustomCredentials && !string.IsNullOrEmpty(auth.CustomUsername))
                ? new SessionAuthentication[] { SessionAuthentication.Default, SessionAuthentication.Ntlm }
                : new SessionAuthentication[] { SessionAuthentication.Default };

            string lastErr = null;
            for (int a = 0; a < authModes.Length; a++)
            {
                sessions.Clear();
                try
                {
                    using (EventLogSession evSession = CreateEventLogSession(targetServer, auth, authModes[a]))
                    {
                        DateTime bootCutoff = DateTime.Now.AddDays(-7);
                        try
                        {
                            EventLogQuery bootQ = new EventLogQuery("System", PathType.LogName, "*[System[(EventID=6005)]]");
                            bootQ.ReverseDirection = true;
                            bootQ.Session = evSession;
                            using (EventLogReader bootR = new EventLogReader(bootQ))
                            {
                                using (EventRecord bootEvt = bootR.ReadEvent(TimeSpan.FromSeconds(2)))
                                {
                                    if (bootEvt != null && bootEvt.TimeCreated.HasValue)
                                    {
                                        DateTime bt = bootEvt.TimeCreated.Value;
                                        if (bt > bootCutoff) bootCutoff = bt;
                                    }
                                }
                            }
                        }
                        catch { }

                        EventLogQuery lsmQ = new EventLogQuery(
                            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                            PathType.LogName,
                            "*[System[(EventID=21 or EventID=23 or EventID=24 or EventID=25)]]");
                        lsmQ.ReverseDirection = true;
                        lsmQ.Session = evSession;

                        HashSet<string> seenSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        Stopwatch sw = Stopwatch.StartNew();
                        int inspected = 0;

                        using (EventLogReader r = new EventLogReader(lsmQ))
                        {
                            EventRecord rec;
                            while ((rec = r.ReadEvent(TimeSpan.FromSeconds(2))) != null)
                            {
                                using (rec)
                                {
                                    inspected++;
                                    if (inspected > 80 || sw.ElapsedMilliseconds > 1500) break;
                                    if (rec.TimeCreated.HasValue && rec.TimeCreated.Value < bootCutoff) break;

                                    string xml = "";
                                    try { xml = rec.ToXml(); } catch { continue; }
                                    if (string.IsNullOrEmpty(xml)) continue;

                                    Match mSid = Regex.Match(xml, @"<SessionID>(\d+)</SessionID>", RegexOptions.IgnoreCase);
                                    if (!mSid.Success) continue;
                                    string sid = mSid.Groups[1].Value;
                                    if (seenSids.Contains(sid)) continue;
                                    seenSids.Add(sid);

                                    if (rec.Id == 23) continue; // Closed/logged off

                                    Match mUser = Regex.Match(xml, @"<User>([^<]+)</User>", RegexOptions.IgnoreCase);
                                    if (!mUser.Success) continue;
                                    string rawUser = mUser.Groups[1].Value.Trim();
                                    if (string.IsNullOrEmpty(rawUser) ||
                                        rawUser.StartsWith("NT AUTHORITY\\", StringComparison.OrdinalIgnoreCase) ||
                                        rawUser.StartsWith("Window Manager\\", StringComparison.OrdinalIgnoreCase) ||
                                        rawUser.StartsWith("Font Driver Host\\", StringComparison.OrdinalIgnoreCase))
                                    {
                                        continue;
                                    }

                                    Match mAddr = Regex.Match(xml, @"<Address>([^<]*)</Address>", RegexOptions.IgnoreCase);
                                    string addr = mAddr.Success ? mAddr.Groups[1].Value.Trim() : "";
                                    string cleanUser = rawUser.Contains("\\") ? rawUser.Substring(rawUser.LastIndexOf('\\') + 1) : rawUser;
                                    bool isTarget = !string.IsNullOrEmpty(targetAccount) &&
                                        (string.Equals(rawUser, targetAccount, StringComparison.OrdinalIgnoreCase) ||
                                         string.Equals(cleanUser, targetAccount, StringComparison.OrdinalIgnoreCase));

                                    string stateLabel = (rec.Id == 24) ? "Disc (Log)" : "Active (Log)";
                                    string timeStr = rec.TimeCreated.HasValue ? rec.TimeCreated.Value.ToString("g") : "";

                                    sessions.Add(new QUserSessionItem
                                    {
                                        UserName = rawUser,
                                        SessionName = string.IsNullOrEmpty(addr) ? "console" : "rdp",
                                        SessionId = sid,
                                        State = stateLabel,
                                        IdleTime = string.IsNullOrEmpty(addr) ? "Console" : addr,
                                        LogonTime = string.Format("{0} (LSM Event {1})", timeStr, rec.Id),
                                        QuerySource = "eventlog",
                                        IsTargetUser = isTarget
                                    });
                                }
                            }
                        }

                        diagNote = string.Format("LSM EventLog checked ({0} event(s), {1} active/disc)", inspected, sessions.Count);
                        return true;
                    }
                }
                catch (Exception ex)
                {
                    lastErr = ex.Message;
                }
            }

            diagNote = "LSM EventLog: " + (lastErr ?? "Unavailable");
            return false;
        }

        private void QueryQUserAsync(string computerName, int? sharedSeq = null, IEnumerable<string> fallbackTargets = null)
        {
            if (string.IsNullOrEmpty(computerName)) return;

            _liveQueryHost = null;
            int qSeq = sharedSeq.HasValue ? sharedSeq.Value : ++_quserLoadSeq;
            string cleanHost = CleanQUserTarget(computerName);

            if (!DomainProfileManager.IsValidRemoteTarget(cleanHost))
            {
                _lvSessions.Items.Clear();
                _btnLogoffUser.Enabled = false;
                _btnLogoffUser.Text = "LOG OFF USER SESSION";
                _isQuserBusy = false;
                UpdateProgressBarVisibility();
                _statusLabel.Text = string.Format("Skipped QUSER for '{0}' (invalid remote hostname/IP characters).", computerName);
                return;
            }

            List<string> candidates = new List<string>();
            string joinedDom = DomainProfileManager.GetJoinedComputerDomainSafe();
            bool isJoinedToTargetDomain = !string.IsNullOrEmpty(joinedDom) &&
                !string.IsNullOrEmpty(_domainName) &&
                !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase) &&
                DomainProfileManager.DomainsMatch(joinedDom, _domainName);

            bool cleanIsIp = Regex.IsMatch(cleanHost, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");
            string fqdnCandidate = (!cleanHost.Contains(".") && !cleanIsIp && !string.IsNullOrEmpty(_domainName) &&
                !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase) &&
                !Regex.IsMatch(_domainName.Trim(), @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
                ? (cleanHost + "." + _domainName)
                : null;

            Action<string> addCandidate = delegate(string raw)
            {
                if (candidates.Count >= 4) return;
                string fb = CleanQUserTarget(raw);
                if (!string.IsNullOrEmpty(fb) &&
                    DomainProfileManager.IsValidRemoteTarget(fb) &&
                    !candidates.Exists(c => string.Equals(c, fb, StringComparison.OrdinalIgnoreCase)))
                {
                    candidates.Add(fb);
                }
            };

            if (!isJoinedToTargetDomain && !string.IsNullOrEmpty(fqdnCandidate))
            {
                // On non-domain or cross-domain workstations, short NetBIOS names lack DNS suffix resolution; try FQDN and IPs first
                addCandidate(fqdnCandidate);
                if (fallbackTargets != null)
                {
                    foreach (string rawFb in fallbackTargets) addCandidate(rawFb);
                }
                addCandidate(cleanHost);
            }
            else
            {
                addCandidate(cleanHost);
                if (!string.IsNullOrEmpty(fqdnCandidate)) addCandidate(fqdnCandidate);
                if (fallbackTargets != null)
                {
                    foreach (string rawFb in fallbackTargets) addCandidate(rawFb);
                }
            }

            AuthSnapshot auth = CaptureAuthSnapshot();
            string targetAccount = _selectedUser != null ? _selectedUser.SamAccountName : "";

            _lvSessions.Items.Clear();
            _btnLogoffUser.Enabled = false;
            _btnLogoffUser.Text = "LOG OFF USER SESSION";
            _isQuserBusy = true;
            UpdateProgressBarVisibility();
            _statusLabel.Text = string.Format("Querying active and disconnected sessions on {0} via QUSER (2.5s timeout)...", candidates.Count > 0 ? candidates[0] : cleanHost);

            ThreadPool.QueueUserWorkItem(state =>
            {
                string quserExe = ResolveSystemToolPath("quser.exe");
                string qwinstaExe = ResolveSystemToolPath("qwinsta.exe");
                bool canRetryExplicitCreds = auth.UseCustomCredentials && !string.IsNullOrEmpty(auth.CustomUsername) && !string.IsNullOrEmpty(auth.CustomPassword) && !IsSameWindowsUser(auth);

                List<QUserSessionItem> sessions = new List<QUserSessionItem>();
                List<string> traceNotes = new List<string>();
                string firstError = null;
                string lastError = null;
                string zeroTarget = null;
                string zeroDiag = null;
                string reachableHost = null;
                string liveHost = null;
                bool hasBadCredError = false;
                string usedTarget = candidates.Count > 0 ? candidates[0] : cleanHost;
                bool ok = false;

                for (int i = 0; i < candidates.Count; i++)
                {
                    if (this.IsDisposed || qSeq != _quserLoadSeq) return;
                    string candidate = candidates[i];
                    List<QUserSessionItem> curSessions;
                    string curError;
                    string curDiag;

                    AuthSnapshot preferredAuth = (canRetryExplicitCreds && !IsLocalMachineTarget(candidate)) ? auth : null;
                    bool curOk = TryExecuteQUser(quserExe, candidate, targetAccount, false, preferredAuth, out curSessions, out curError, out curDiag);

                    // If targeting local workstation/server via remote RPC fails, query local Terminal Services directly
                    if ((!curOk || (curOk && curSessions.Count == 0)) && IsLocalMachineTarget(candidate))
                    {
                        List<QUserSessionItem> localSessions;
                        string localError;
                        string localDiag;
                        if (TryExecuteQUser(quserExe, candidate, targetAccount, true, null, out localSessions, out localError, out localDiag))
                        {
                            if (!curOk || localSessions.Count > 0)
                            {
                                curSessions = localSessions;
                                curError = null;
                                curDiag = localDiag;
                                curOk = true;
                            }
                        }
                    }

                    if (curOk) liveHost = candidate;

                    // Only cross-check qwinsta if quser actually reached the host (skip if RPC timed out / unavailable / access denied / bad creds)
                    if (((!curOk && !IsQUserTimeoutOrRpcUnavailable(curError) && !IsQUserAccessDenied(curError) && !DomainProfileManager.TestIsBadCredentialError(curError)) || (curOk && curSessions.Count == 0)))
                    {
                        bool tryLocalQwinsta = IsLocalMachineTarget(candidate);
                        List<QUserSessionItem> qwSessions;
                        int qwSysCount;
                        string qwErr;
                        bool qwOk = TryExecuteQWinsta(qwinstaExe, candidate, targetAccount, false, preferredAuth, out qwSessions, out qwSysCount, out qwErr);

                        if (!qwOk && tryLocalQwinsta)
                        {
                            List<QUserSessionItem> qwLocalSessions;
                            int qwLocalSys;
                            string qwLocalErr;
                            if (TryExecuteQWinsta(qwinstaExe, candidate, targetAccount, true, null, out qwLocalSessions, out qwLocalSys, out qwLocalErr))
                            {
                                qwSessions = qwLocalSessions;
                                qwSysCount = qwLocalSys;
                                qwOk = true;
                                qwErr = null;
                            }
                        }

                        if (qwOk && qwSessions.Count > 0)
                        {
                            curSessions = qwSessions;
                            curError = null;
                            curOk = true;
                            liveHost = candidate;
                        }
                        else if (qwOk && qwSysCount > 0)
                        {
                            string baseNote = !string.IsNullOrEmpty(curDiag) ? curDiag : (!string.IsNullOrEmpty(curError) ? curError : "QUSER: 0 users");
                            curDiag = string.Format("{0}; QWINSTA: {1} system/listener session(s)", baseNote, qwSysCount);
                            curOk = true;
                            liveHost = candidate;
                        }
                        else if (!string.IsNullOrEmpty(qwErr))
                        {
                            traceNotes.Add(candidate + " qwinsta: " + qwErr);
                            if (DomainProfileManager.TestIsBadCredentialError(qwErr))
                            {
                                curError = qwErr;
                                curOk = false;
                            }
                        }
                    }

                    if (curOk && curSessions.Count > 0)
                    {
                        sessions = curSessions;
                        usedTarget = candidate;
                        reachableHost = candidate;
                        ok = true;
                        break;
                    }
                    else if (curOk)
                    {
                        if (zeroTarget == null)
                        {
                            zeroTarget = candidate;
                            reachableHost = candidate;
                            zeroDiag = !string.IsNullOrEmpty(curDiag) ? curDiag : "0 active or disconnected sessions reported";
                        }
                        traceNotes.Add(candidate + ": " + (curDiag ?? "0 sessions"));
                        // Host responded cleanly with 0 sessions; no need to hammer remaining aliases unless EventLog fallback finds something
                        break;
                    }
                    else if (!string.IsNullOrEmpty(curError))
                    {
                        traceNotes.Add(candidate + ": " + curError);
                        if (firstError == null) firstError = curError;
                        lastError = curError;
                        if (DomainProfileManager.TestIsBadCredentialError(curError))
                        {
                            hasBadCredError = true;
                            reachableHost = candidate;
                            break;
                        }
                        if (IsQUserAccessDenied(curError))
                        {
                            // Host is online and answered RPC with Access Denied; immediately fall back to LSM Event Log on this reachable host
                            reachableHost = candidate;
                            break;
                        }
                    }
                }

                // Fallback: if QUSER/QWINSTA found 0 sessions (or hit Access Denied on an online host), check TerminalServices-LocalSessionManager Event Log
                if (!ok && !hasBadCredError && (!string.IsNullOrEmpty(reachableHost) || zeroTarget != null || !IsQUserTimeoutOrRpcUnavailable(lastError)) && !this.IsDisposed && qSeq == _quserLoadSeq)
                {
                    string evTarget = !string.IsNullOrEmpty(zeroTarget) ? zeroTarget : (!string.IsNullOrEmpty(reachableHost) ? reachableHost : usedTarget);
                    List<QUserSessionItem> evSessions;
                    string evDiag;
                    if (TryQuerySessionsFromEventLog(evTarget, targetAccount, auth, out evSessions, out evDiag))
                    {
                        if (evSessions.Count > 0)
                        {
                            sessions = evSessions;
                            usedTarget = evTarget;
                            ok = true;
                        }
                        else if (!string.IsNullOrEmpty(evDiag))
                        {
                            traceNotes.Add(evTarget + " " + evDiag);
                            if (!string.IsNullOrEmpty(zeroDiag)) zeroDiag = zeroDiag + "; " + evDiag;
                        }
                    }
                    else if (!string.IsNullOrEmpty(evDiag))
                    {
                        traceNotes.Add(evTarget + " " + evDiag);
                    }
                }

                if (!ok && zeroTarget != null)
                {
                    usedTarget = zeroTarget;
                    ok = true;
                }

                string combinedTrace = traceNotes.Count > 0 ? string.Join(" | ", traceNotes.ToArray()) : "";
                string finalError = null;
                if (!ok)
                {
                    finalError = !string.IsNullOrEmpty(lastError) && !string.IsNullOrEmpty(reachableHost)
                        ? lastError
                        : (!string.IsNullOrEmpty(firstError) ? firstError : (!string.IsNullOrEmpty(lastError) ? lastError : "Unable to query sessions via QUSER."));
                    if (IsQUserAccessDenied(finalError) && !auth.UseCustomCredentials)
                    {
                        finalError += " (Ensure AllowRemoteRPC / admin permissions on target or switch credentials).";
                    }
                }

                if (this.IsDisposed) return;
                try
                {
                    this.BeginInvoke((Action)(() =>
                    {
                        if (this.IsDisposed || qSeq != _quserLoadSeq) return;
                        _isQuserBusy = false;
                        UpdateProgressBarVisibility();
                        _lvSessions.Items.Clear();

                        if (ok)
                        {
                            _selectedComputer = usedTarget;
                            _liveQueryHost = string.Equals(liveHost, usedTarget, StringComparison.OrdinalIgnoreCase) ? liveHost : null;
                        }
                        else if (!string.IsNullOrEmpty(reachableHost))
                        {
                            _selectedComputer = reachableHost;
                        }

                        if (!ok)
                        {
                            _statusLabel.Text = string.Format("QUSER notice for {0}: {1}", cleanHost, finalError);
                            ListViewItem errItem = new ListViewItem("(Sessions unavailable)");
                            errItem.SubItems.Add("");
                            errItem.SubItems.Add("Error");
                            errItem.SubItems.Add("");
                            errItem.SubItems.Add(finalError);
                            errItem.SubItems.Add(cleanHost);
                            errItem.ToolTipText = !string.IsNullOrEmpty(combinedTrace) ? combinedTrace : finalError;
                            errItem.ForeColor = _isDarkMode ? Color.FromArgb(251, 191, 36) : Color.FromArgb(180, 83, 9);
                            _lvSessions.Items.Add(errItem);
                            return;
                        }

                        if (sessions.Count == 0)
                        {
                            string zeroSummary = !string.IsNullOrEmpty(zeroDiag) ? zeroDiag : "0 active or disconnected sessions reported";
                            ListViewItem emptyItem = new ListViewItem("(No active sessions)");
                            emptyItem.SubItems.Add("");
                            emptyItem.SubItems.Add("None");
                            emptyItem.SubItems.Add("");
                            emptyItem.SubItems.Add(zeroSummary);
                            emptyItem.SubItems.Add(usedTarget);
                            emptyItem.ToolTipText = !string.IsNullOrEmpty(combinedTrace)
                                ? combinedTrace
                                : string.Format("Target {0} responded with 0 active/disconnected user sessions ({1}).", usedTarget, zeroSummary);
                            emptyItem.ForeColor = _isDarkMode ? Color.FromArgb(148, 163, 184) : Color.DimGray;
                            _lvSessions.Items.Add(emptyItem);
                            _statusLabel.Text = string.Format("QUSER queried {0}: {1}.", usedTarget, zeroSummary);
                            return;
                        }

                        foreach (var s in sessions)
                        {
                            ListViewItem item = new ListViewItem(s.UserName);
                            item.SubItems.Add(s.SessionId);
                            item.SubItems.Add(s.State);
                            item.SubItems.Add(s.IdleTime);
                            item.SubItems.Add(s.LogonTime);
                            item.SubItems.Add(s.IsTargetUser ? "NAME MATCH" : usedTarget);
                            item.ToolTipText = string.Format("User: {0} | ID: {1} | State: {2} | Idle: {3} | Logon: {4} | Host: {5}",
                                s.UserName, s.SessionId, s.State, s.IdleTime, s.LogonTime, usedTarget);
                            item.Tag = s;

                            if (s.IsTargetUser)
                            {
                                item.BackColor = Color.FromArgb(254, 226, 226); // red-100 highlight target user
                                item.ForeColor = Color.FromArgb(153, 27, 27);
                                if (_listBoldFont != null) item.Font = _listBoldFont;
                            }

                            _lvSessions.Items.Add(item);
                        }

                        _statusLabel.Text = string.Format("{0} returned {1} session row(s) on {2}.",
                            string.IsNullOrEmpty(sessions[0].LiveHost) ? "Session diagnostics" : "QUSER", sessions.Count, usedTarget);
                    }));
                }
                catch { }
            });
        }

        // -------------------------------------------------------------
        // SESSION SELECTION & LOGOFF
        // -------------------------------------------------------------
        private void SessionSelectionChanged(object sender, EventArgs e)
        {
            if (_lvSessions.SelectedItems.Count == 0)
            {
                _selectedSession = null;
                _btnLogoffUser.Enabled = false;
                _btnLogoffUser.Text = "LOG OFF USER SESSION";
                return;
            }

            _selectedSession = _lvSessions.SelectedItems[0].Tag as QUserSessionItem;
            if (_selectedSession == null)
            {
                _btnLogoffUser.Enabled = false;
                _btnLogoffUser.Text = "LOG OFF USER SESSION";
                return;
            }

            if (string.IsNullOrEmpty(_selectedSession.LiveHost))
            {
                _btnLogoffUser.Enabled = false;
                _btnLogoffUser.Text = "LOG OFF USER SESSION";
                _statusLabel.Text = string.Format("Session {0} ({1}) is from Event Log diagnostics; live QUSER/QWINSTA access is required for remote logoff.",
                    _selectedSession.SessionId, _selectedSession.UserName);
                return;
            }

            _btnLogoffUser.Enabled = true;
            _btnLogoffUser.Text = string.Format("LOG OFF '{0}'", _selectedSession.UserName.ToUpper());
            _statusLabel.Text = string.Format("Session {0} for user '{1}' on {2} selected (State: {3}). Click button below to log off this session.",
                _selectedSession.SessionId, _selectedSession.UserName, _selectedComputer, _selectedSession.State);
        }

        private void LogoffUserClick(object sender, EventArgs e)
        {
            if (_selectedSession == null || _isQuserBusy) return;
            string cleanHost = _selectedSession.LiveHost;
            if (!DomainProfileManager.IsValidSessionId(_selectedSession.SessionId) ||
                !DomainProfileManager.IsValidRemoteTarget(cleanHost) ||
                !string.Equals(cleanHost, _selectedComputer, StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show("Select a live QUSER session on the current computer.", "Session Verification Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string confirmMsg = string.Format(
                "REMOTE LOGOFF\r\n\r\n" +
                "User:        {0}\r\n" +
                "Computer:    {1}\r\n" +
                "Session ID:  {2}\r\n" +
                "State:       {3}\r\n\r\n" +
                "Logging off immediately ends this session. Unsaved work may be lost.\r\n" +
                "Are you sure you want to proceed?",
                _selectedSession.UserName, cleanHost, _selectedSession.SessionId, _selectedSession.State);

            DialogResult confirm = MessageBox.Show(confirmMsg, "CONFIRM REMOTE LOGOFF", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            bool prevEnabled = _btnLogoffUser != null ? _btnLogoffUser.Enabled : false;
            try
            {
                if (_btnLogoffUser != null) _btnLogoffUser.Enabled = false;
                Cursor.Current = Cursors.WaitCursor;
                _statusLabel.Text = string.Format("Verifying & logging off session {0} ({1}) on {2}...", _selectedSession.SessionId, _selectedSession.UserName, cleanHost);

                string logoffExe = ResolveSystemToolPath("logoff.exe");
                bool isLocal = IsLocalMachineTarget(cleanHost);
                string logoffArgs = isLocal
                    ? _selectedSession.SessionId.Trim()
                    : string.Format("{0} /server:{1}", _selectedSession.SessionId.Trim(), cleanHost);
                AuthSnapshot auth = CaptureAuthSnapshot();
                bool useExplicitNetCreds = !isLocal && auth.UseCustomCredentials && !string.IsNullOrEmpty(auth.CustomUsername) && !string.IsNullOrEmpty(auth.CustomPassword) && !IsSameWindowsUser(auth);
                AuthSnapshot remoteAuth = useExplicitNetCreds ? auth : null;

                List<QUserSessionItem> currentSessions;
                string queryError;
                string queryNote;
                bool queried;
                if (string.Equals(_selectedSession.QuerySource, "qwinsta", StringComparison.OrdinalIgnoreCase))
                {
                    int dummySys;
                    queried = TryExecuteQWinsta(ResolveSystemToolPath("qwinsta.exe"), cleanHost, "", isLocal, remoteAuth, out currentSessions, out dummySys, out queryError);
                }
                else
                {
                    queried = TryExecuteQUser(ResolveSystemToolPath("quser.exe"), cleanHost, "", isLocal, remoteAuth, out currentSessions, out queryError, out queryNote);
                }

                bool stillMatches = queried && currentSessions != null && currentSessions.Exists(session =>
                    session.SessionId == _selectedSession.SessionId &&
                    string.Equals(session.UserName, _selectedSession.UserName, StringComparison.OrdinalIgnoreCase) &&
                    session.LogonTime == _selectedSession.LogonTime);
                if (!stillMatches)
                {
                    MessageBox.Show("The selected session could not be verified. Refresh and select the current session.\r\n" +
                        (queryError ?? ""), "Logoff Canceled", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    QueryQUserAsync(cleanHost);
                    return;
                }

                int exitCode;
                string stdout;
                string stderr;
                string startErr;
                bool started = ExecuteProcessWithCapture(logoffExe, logoffArgs, remoteAuth, 8000, out exitCode, out stdout, out stderr, out startErr);

                if (started && exitCode == 0)
                {
                    MessageBox.Show(string.Format("User '{0}' (Session {1}) has been logged off from {2}.", _selectedSession.UserName, _selectedSession.SessionId, cleanHost), "Logoff Successful", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    QueryQUserAsync(_selectedComputer);
                }
                else
                {
                    string rawErr = !started
                        ? (startErr ?? "Failed to execute logoff.exe.")
                        : (!string.IsNullOrWhiteSpace(stderr)
                            ? stderr
                            : (!string.IsNullOrWhiteSpace(stdout) ? stdout : string.Format("logoff.exe returned exit code {0}.", exitCode)));
                    rawErr = Regex.Replace(rawErr, @"\s+", " ").Trim();

                    string extraGuidance = "";
                    if (IsQUserAccessDenied(rawErr) || exitCode == 1 || exitCode == 5)
                    {
                        extraGuidance = "\r\n\r\nNote: The target Windows 10/11 workstation may have remote Terminal Services RPC blocked (AllowRemoteRPC=0 or firewall). Verify remote RPC permissions on the target or use 'REBOOT SELECTED COMPUTER' to clear the locked session.";
                    }

                    MessageBox.Show(
                        string.Format("Unable to remotely log off Session {0} ({1}) on {2}.\r\n\r\nDetails: {3}{4}",
                            _selectedSession.SessionId, _selectedSession.UserName, cleanHost, rawErr, extraGuidance),
                        "Remote Logoff Notice",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to log off session: " + ex.Message, "Logoff Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                Cursor.Current = Cursors.Default;
                if (_btnLogoffUser != null && !_btnLogoffUser.IsDisposed)
                {
                    _btnLogoffUser.Enabled = !_isQuserBusy && _selectedSession != null && !string.IsNullOrEmpty(_selectedSession.LiveHost) && prevEnabled;
                }
            }
        }

        // -------------------------------------------------------------
        // UNLOCK ACCOUNT ACTION
        // -------------------------------------------------------------
        private void UnlockAccountClick(object sender, EventArgs e)
        {
            if (_selectedUser == null) return;
            string sam = _selectedUser.SamAccountName;

            DialogResult confirm = MessageBox.Show(
                this,
                string.Format("Do you want to unlock the account '{0}' in Active Directory?\r\n\r\nThis clears the account lockout only. It does not change the password.", sam),
                "Confirm Account Unlock",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2);

            if (confirm != DialogResult.Yes) return;

            try
            {
                // Native LDAP unlock: set lockoutTime = 0
                using (DirectoryEntry root = CreateLdapRootEntry(_domainName))
                using (DirectorySearcher searcher = new DirectorySearcher(root) { ReferralChasing = ReferralChasingOption.None })
                {
                    searcher.Filter = string.Format("(&(objectCategory=person)(objectClass=user)(samaccountname={0}))", DomainProfileManager.EscapeLdapFilterValue(sam));
                    SearchResult res = searcher.FindOne();
                    if (res != null)
                    {
                        using (DirectoryEntry entry = GetDirectoryEntryFromPath(res.Path))
                        {
                            entry.Properties["lockoutTime"].Value = 0;
                            entry.CommitChanges();
                        }

                        _selectedUser.IsCurrentlyLocked = false;
                        _currentLockedUsers.Remove(_selectedUser);
                        _historicalUsers.Insert(0, _selectedUser);
                        PopulateAccountLists(sam);
                        _countsLabel.Text = string.Format("Locked: {0}  |  Historical: {1}", _currentLockedUsers.Count, _historicalUsers.Count);

                        DialogResult pwdChoice = MessageBox.Show(
                            string.Format("The account '{0}' has been unlocked successfully in Active Directory.\r\n\r\nWould you also like to reset this user's password now?", sam),
                            "Account Unlocked - Reset Password?",
                            MessageBoxButtons.YesNo,
                            MessageBoxIcon.Information);

                        if (pwdChoice == DialogResult.Yes)
                        {
                            ResetPasswordClick(null, null);
                        }
                    }
                    else
                    {
                        MessageBox.Show("Could not find user in Active Directory: " + sam, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to unlock account: " + ex.Message, "Unlock Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // -------------------------------------------------------------
        // RESET PASSWORD ACTION
        // -------------------------------------------------------------
        private void ResetPasswordClick(object sender, EventArgs e)
        {
            if (_selectedUser == null) return;
            string sam = _selectedUser.SamAccountName;

            using (PasswordPromptForm dlg = new PasswordPromptForm(sam))
            {
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    string newPassword = dlg.Password;
                    if (string.IsNullOrWhiteSpace(newPassword))
                    {
                        MessageBox.Show("The new password cannot be blank.", "Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }

                    bool resetSucceeded = false;
                    bool passwordWriteStarted = false;
                    bool passwordChanged = false;
                    Exception primaryEx = null;
                    try
                    {
                        using (PrincipalContext ctx = CreatePrincipalContext(_domainName))
                        {
                            using (UserPrincipal user = UserPrincipal.FindByIdentity(ctx, sam))
                            {
                                if (user != null)
                                {
                                    passwordWriteStarted = true;
                                    user.SetPassword(newPassword);
                                    passwordChanged = true;
                                    if (dlg.MustChangePasswordAtNextLogon)
                                    {
                                        user.ExpirePasswordNow();
                                    }
                                    user.Save();
                                    resetSucceeded = true;
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        primaryEx = ex;
                    }

                    if (!resetSucceeded && passwordWriteStarted)
                    {
                        string detail = passwordChanged
                            ? "The password changed, but AD could not complete the remaining account update."
                            : "The password reset outcome is unknown. Check the account before retrying.";
                        MessageBox.Show(detail + "\r\n\r\n" + (primaryEx == null ? "" : primaryEx.Message),
                            "Password Reset Notice", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }

                    // Fallback to native DirectoryEntry SetPassword if PrincipalContext cannot negotiate kpasswd/Kerberos before password write
                    if (!resetSucceeded)
                    {
                        try
                        {
                            using (DirectoryEntry root = CreateLdapRootEntry(_domainName))
                            using (DirectorySearcher searcher = new DirectorySearcher(root) { ReferralChasing = ReferralChasingOption.None })
                            {
                                searcher.Filter = string.Format("(&(objectCategory=person)(objectClass=user)(samaccountname={0}))", DomainProfileManager.EscapeLdapFilterValue(sam));
                                SearchResult res = searcher.FindOne();
                                if (res != null)
                                {
                                    using (DirectoryEntry entry = GetDirectoryEntryFromPath(res.Path))
                                    {
                                        passwordWriteStarted = true;
                                        entry.Invoke("SetPassword", new object[] { newPassword });
                                        passwordChanged = true;
                                        if (dlg.MustChangePasswordAtNextLogon)
                                        {
                                            entry.Properties["pwdLastSet"].Value = 0;
                                        }
                                        entry.CommitChanges();
                                        resetSucceeded = true;
                                    }
                                }
                                else if (primaryEx == null)
                                {
                                    MessageBox.Show("User principal not found: " + sam, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                                    return;
                                }
                            }
                        }
                        catch (Exception fallbackEx)
                        {
                            string detail = passwordChanged
                                ? "The password changed, but AD could not complete the remaining account update."
                                : (passwordWriteStarted ? "The password reset outcome is unknown." : "The account could not be prepared for a password reset.");
                            MessageBox.Show(detail + "\r\n\r\n" + fallbackEx.Message,
                                "Password Reset Notice", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            return;
                        }
                    }

                    if (resetSucceeded)
                    {
                        MessageBox.Show(string.Format("The password for '{0}' was reset successfully in Active Directory.{1}",
                            sam,
                            dlg.MustChangePasswordAtNextLogon ? "\r\n(User must change password at next logon)." : ""),
                            "Password Reset Complete", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    else if (primaryEx != null)
                    {
                        MessageBox.Show("Failed to reset password: " + primaryEx.Message, "Password Reset Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        // -------------------------------------------------------------
        // REMOTE REBOOT WITH MULTI-USER SAFETY WARNING
        // -------------------------------------------------------------
        private void RebootComputerClick(object sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(_selectedComputer)) return;

            string cleanHost = CleanQUserTarget(_selectedComputer);
            bool isIp = Regex.IsMatch(cleanHost, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");

            int activeCount = 0;
            foreach (ListViewItem lvi in _lvSessions.Items)
            {
                if (lvi.Tag is QUserSessionItem) activeCount++;
            }

            bool hasCallerCompSelected = (_lstCallerComputers != null && _lstCallerComputers.SelectedItem != null);
            if (isIp && !hasCallerCompSelected && activeCount == 0)
            {
                MessageBox.Show("Remote reboot cannot be executed against unverified IP address targets without active Windows sessions. Select a managed Windows workstation or server.", "Reboot Skipped", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (!DomainProfileManager.IsValidRemoteTarget(cleanHost))
            {
                MessageBox.Show("Invalid target computer name for remote reboot.", "Validation Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (!cleanHost.Contains(".") &&
                !isIp &&
                !IsLocalMachineTarget(cleanHost) &&
                !string.IsNullOrEmpty(_domainName) &&
                !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase) &&
                !Regex.IsMatch(_domainName.Trim(), @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
            {
                string joinedDom = DomainProfileManager.GetJoinedComputerDomainSafe();
                if (!DomainProfileManager.DomainsMatch(joinedDom, _domainName))
                {
                    cleanHost = cleanHost + "." + _domainName;
                }
            }

            string warning = string.Format(
                "REMOTE COMPUTER RESTART\r\n\r\n" +
                "You are about to restart: {0}\r\n\r\n" +
                "SAFETY CHECK:\r\n" +
                "QUSER detected {1} session(s) currently on this PC.\r\n" +
                "Rebooting will terminate work for ALL currently logged-in users.\r\n\r\n" +
                "Are you absolutely sure you want to restart {0}?",
                cleanHost, activeCount);

            DialogResult confirm = MessageBox.Show(warning, "CONFIRM REMOTE COMPUTER REBOOT", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            bool prevEnabled = _btnRebootComputer != null ? _btnRebootComputer.Enabled : false;
            try
            {
                if (_btnRebootComputer != null) _btnRebootComputer.Enabled = false;
                Cursor.Current = Cursors.WaitCursor;
                _statusLabel.Text = string.Format("Dispatching remote reboot command to {0}...", cleanHost);

                string shutdownExe = ResolveSystemToolPath("shutdown.exe");
                bool isLocal = IsLocalMachineTarget(cleanHost);
                string shutdownArgs = isLocal
                    ? "/r /t 10 /d p:4:1 /c \"Restart initiated by Account Lockout Helper.\""
                    : string.Format("/r /m \\\\{0} /t 10 /d p:4:1 /c \"Remote restart initiated by Account Lockout Helper.\"", cleanHost);
                AuthSnapshot auth = CaptureAuthSnapshot();
                bool useExplicitNetCreds = !isLocal && auth.UseCustomCredentials && !string.IsNullOrEmpty(auth.CustomUsername) && !string.IsNullOrEmpty(auth.CustomPassword) && !IsSameWindowsUser(auth);

                int exitCode;
                string stdout;
                string stderr;
                string startErr;
                bool started = ExecuteProcessWithCapture(shutdownExe, shutdownArgs, useExplicitNetCreds ? auth : null, 8000, out exitCode, out stdout, out stderr, out startErr);

                if (started && exitCode == 0)
                {
                    MessageBox.Show(string.Format("Reboot command sent to {0} (10-second countdown initiated).", cleanHost), "Reboot Dispatched", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    _lvSessions.Items.Clear();
                }
                else
                {
                    string rawErr = !started
                        ? (startErr ?? "Failed to execute shutdown.exe.")
                        : (!string.IsNullOrWhiteSpace(stderr)
                            ? stderr
                            : (!string.IsNullOrWhiteSpace(stdout) ? stdout : string.Format("shutdown.exe returned exit code {0}.", exitCode)));
                    rawErr = Regex.Replace(rawErr, @"\s+", " ").Trim();

                    string extraGuidance = "";
                    if (IsQUserAccessDenied(rawErr) || exitCode == 5 || exitCode == 1)
                    {
                        extraGuidance = "\r\n\r\nNote: Verify Administrative privileges and File/Printer Sharing (SMB/RPC) firewall rules on the target workstation.";
                    }

                    MessageBox.Show(
                        string.Format("Unable to remotely reboot {0}.\r\n\r\nDetails: {1}{2}", cleanHost, rawErr, extraGuidance),
                        "Remote Reboot Notice",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to dispatch reboot command: " + ex.Message, "Reboot Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                Cursor.Current = Cursors.Default;
                if (_btnRebootComputer != null && !_btnRebootComputer.IsDisposed)
                {
                    _btnRebootComputer.Enabled = !string.IsNullOrEmpty(_selectedComputer) && prevEnabled;
                }
            }
        }

        // -------------------------------------------------------------
        // CLIPBOARD COPY HELPERS
        // -------------------------------------------------------------
        private void CopyToClipboard(string text, string successMsg)
        {
            if (string.IsNullOrEmpty(text)) return;
            try
            {
                Clipboard.SetText(text);
                _statusLabel.Text = successMsg;
            }
            catch (Exception ex)
            {
                MessageBox.Show("Clipboard error: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void CopyFullTicket()
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            sb.AppendLine("ACCOUNT LOCKOUT TICKET SUMMARY");
            sb.AppendLine("=============================");
            sb.AppendLine(string.Format("Generated: {0:yyyy-MM-dd HH:mm:ss}", DateTime.Now));
            sb.AppendLine();
            sb.AppendLine(_rtbAccountDetails.Text);
            sb.AppendLine();
            sb.AppendLine("=============================");
            sb.AppendLine("COMPUTER / SESSION INFORMATION");
            sb.AppendLine("=============================");
            sb.AppendLine(_rtbComputerDetails.Text);
            sb.AppendLine();
            sb.AppendLine("=============================");
            sb.AppendLine("CURRENT SESSION LIST (QUSER)");
            sb.AppendLine("=============================");
            if (_lvSessions.Items.Count == 0)
            {
                sb.AppendLine("No session rows currently shown.");
            }
            else
            {
                foreach (ListViewItem item in _lvSessions.Items)
                {
                    sb.AppendLine(string.Format("{0} | Session {1} | {2} | Idle {3} | Logon {4} | {5}",
                        item.SubItems[0].Text, item.SubItems[1].Text, item.SubItems[2].Text,
                        item.SubItems[3].Text, item.SubItems[4].Text, item.SubItems[5].Text));
                }
            }

            CopyToClipboard(sb.ToString(), "Full investigation ticket copied to clipboard.");
        }

        private string NormalizeAccount(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string s = raw.Trim();
            if (s.Contains("\\")) s = s.Substring(s.LastIndexOf('\\') + 1);
            if (s.Contains("@")) s = s.Substring(0, s.IndexOf('@'));
            return s.Trim();
        }

        private string NormalizeComputer(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string s = raw.Trim();
            if (s.StartsWith("\\\\")) s = s.Substring(2);
            if (s == "-" || s == "?" || s.Equals("unknown", StringComparison.OrdinalIgnoreCase)) return "";
            return s;
        }

        private string DecodeLogonType(string type)
        {
            if (string.IsNullOrEmpty(type)) return "";
            string t = type.Trim();
            switch (t)
            {
                case "2": return "Type 2 (Interactive Console)";
                case "3": return "Type 3 (Network / Wi-Fi / SMB)";
                case "4": return "Type 4 (Batch Job)";
                case "5": return "Type 5 (Windows Service)";
                case "7": return "Type 7 (Unlock Workstation)";
                case "8": return "Type 8 (Network Cleartext)";
                case "9": return "Type 9 (NewCredentials)";
                case "10": return "Type 10 (Remote Desktop / RDP)";
                case "11": return "Type 11 (Cached Interactive)";
                default: return "Type " + t;
            }
        }

        private string DecodeSubStatus(string status)
        {
            if (string.IsNullOrEmpty(status)) return "";
            string s = status.Trim();
            if (s.Equals("0xC000006A", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225578", StringComparison.OrdinalIgnoreCase))
                return "0xC000006A (Bad Password)";
            if (s.Equals("0xC0000064", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225572", StringComparison.OrdinalIgnoreCase))
                return "0xC0000064 (Unknown User)";
            if (s.Equals("0xC000006D", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225581", StringComparison.OrdinalIgnoreCase))
                return "0xC000006D (Logon Failure / Bad User or Password)";
            if (s.Equals("0xC000006E", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225582", StringComparison.OrdinalIgnoreCase))
                return "0xC000006E (Account Restriction)";
            if (s.Equals("0xC000006F", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225583", StringComparison.OrdinalIgnoreCase))
                return "0xC000006F (Outside Logon Hours)";
            if (s.Equals("0xC0000070", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225584", StringComparison.OrdinalIgnoreCase))
                return "0xC0000070 (Workstation Restriction)";
            if (s.Equals("0xC0000133", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225779", StringComparison.OrdinalIgnoreCase))
                return "0xC0000133 (Clock Skew Too Great)";
            if (s.Equals("0xC000015B", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225819", StringComparison.OrdinalIgnoreCase))
                return "0xC000015B (Logon Type Not Granted)";
            if (s.Equals("0x0", StringComparison.OrdinalIgnoreCase) || s.Equals("0", StringComparison.OrdinalIgnoreCase))
                return "0x0 (Validation Success)";
            if (s.Equals("0x19", StringComparison.OrdinalIgnoreCase) || s.Equals("25", StringComparison.OrdinalIgnoreCase))
                return "0x19 (Kerberos Pre-Auth Required)";
            if (s.Equals("0x25", StringComparison.OrdinalIgnoreCase) || s.Equals("37", StringComparison.OrdinalIgnoreCase))
                return "0x25 (Kerberos Clock Skew Too Great)";
            if (s.Equals("0x6", StringComparison.OrdinalIgnoreCase) || s.Equals("6", StringComparison.OrdinalIgnoreCase))
                return "0x6 (Kerberos Client Not Found)";
            if (s.Equals("0xC", StringComparison.OrdinalIgnoreCase) || s.Equals("12", StringComparison.OrdinalIgnoreCase))
                return "0xC (Policy / Logon Hours / Workstation Restriction)";
            if (s.Equals("0xC0000234", StringComparison.OrdinalIgnoreCase) || s.Equals("3221226036", StringComparison.OrdinalIgnoreCase))
                return "0xC0000234 (Account Locked Out)";
            if (s.Equals("0xC0000072", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225586", StringComparison.OrdinalIgnoreCase))
                return "0xC0000072 (Account Disabled)";
            if (s.Equals("0xC0000193", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225875", StringComparison.OrdinalIgnoreCase))
                return "0xC0000193 (Account Expired)";
            if (s.Equals("0xC0000071", StringComparison.OrdinalIgnoreCase) || s.Equals("3221225585", StringComparison.OrdinalIgnoreCase))
                return "0xC0000071 (Password Expired)";
            if (s.Equals("0xC0000224", StringComparison.OrdinalIgnoreCase) || s.Equals("3221226020", StringComparison.OrdinalIgnoreCase))
                return "0xC0000224 (User Must Change Password)";
            if (s.Equals("0x18", StringComparison.OrdinalIgnoreCase) || s.Equals("24", StringComparison.OrdinalIgnoreCase))
                return "0x18 (Bad Password / Pre-Auth Failed)";
            if (s.Equals("0x12", StringComparison.OrdinalIgnoreCase) || s.Equals("18", StringComparison.OrdinalIgnoreCase))
                return "0x12 (Account Locked)";
            if (s.Equals("0x17", StringComparison.OrdinalIgnoreCase) || s.Equals("23", StringComparison.OrdinalIgnoreCase))
                return "0x17 (Password Expired)";
            return s;
        }

        // Removed obsolete GetNamedEventData(EventRecord, string) helper; XML extracted once per event record via GetNamedEventDataFromXml.
    }

    // -------------------------------------------------------------
    // PASSWORD PROMPT DIALOG
    // -------------------------------------------------------------
    public class PasswordPromptForm : Form
    {
        private TextBox _txtPassword;
        private CheckBox _chkShow;
        private CheckBox _chkMustChange;
        public string Password { get { return _txtPassword.Text; } }
        public bool MustChangePasswordAtNextLogon { get { return _chkMustChange.Checked; } }

        public PasswordPromptForm(string accountName)
        {
            this.Text = "Set New Password - " + accountName;
            this.Size = new Size(460, 235);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Label lbl = new Label();
            lbl.Text = string.Format("Enter the new password to set for '{0}':", accountName);
            lbl.Location = new Point(16, 16);
            lbl.AutoSize = true;
            this.Controls.Add(lbl);

            _txtPassword = new TextBox();
            _txtPassword.Location = new Point(18, 44);
            _txtPassword.Size = new Size(408, 24);
            _txtPassword.UseSystemPasswordChar = true;
            this.Controls.Add(_txtPassword);

            _chkShow = new CheckBox();
            _chkShow.Text = "Show password characters";
            _chkShow.Location = new Point(18, 76);
            _chkShow.AutoSize = true;
            _chkShow.CheckedChanged += (s, e) => _txtPassword.UseSystemPasswordChar = !_chkShow.Checked;
            this.Controls.Add(_chkShow);

            _chkMustChange = new CheckBox();
            _chkMustChange.Text = "User must change password at next logon";
            _chkMustChange.Location = new Point(18, 104);
            _chkMustChange.AutoSize = true;
            _chkMustChange.Checked = true;
            this.Controls.Add(_chkMustChange);

            Button btnOk = new Button();
            btnOk.Text = "OK";
            btnOk.DialogResult = DialogResult.OK;
            btnOk.Location = new Point(255, 145);
            btnOk.Size = new Size(80, 32);
            this.Controls.Add(btnOk);

            Button btnCancel = new Button();
            btnCancel.Text = "Cancel";
            btnCancel.DialogResult = DialogResult.Cancel;
            btnCancel.Location = new Point(345, 145);
            btnCancel.Size = new Size(80, 32);
            this.Controls.Add(btnCancel);

            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;
        }
    }

    // -------------------------------------------------------------
    // PROFILE NAME PROMPT DIALOG (NEW / RENAME DOMAIN PROFILE)
    // -------------------------------------------------------------
    public class ProfileNamePromptDialog : Form
    {
        private TextBox _txtName;
        public string ProfileName { get { return (_txtName.Text ?? "").Trim(); } }

        public ProfileNamePromptDialog(string title, string promptText, string initialValue, bool darkMode)
        {
            this.Text = title;
            this.Size = new Size(440, 190);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color inputBg = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            Label lbl = new Label();
            lbl.UseMnemonic = false;
            lbl.Text = promptText;
            lbl.Location = new Point(16, 16);
            lbl.AutoSize = true;
            lbl.ForeColor = textPrimary;
            this.Controls.Add(lbl);

            _txtName = new TextBox();
            _txtName.Location = new Point(18, 44);
            _txtName.Size = new Size(388, 24);
            _txtName.Text = initialValue ?? "";
            _txtName.BackColor = inputBg;
            _txtName.ForeColor = textPrimary;
            this.Controls.Add(_txtName);

            Button btnOk = new Button();
            btnOk.Text = "OK";
            btnOk.Location = new Point(236, 98);
            btnOk.Size = new Size(80, 32);
            btnOk.BackColor = Color.FromArgb(37, 99, 235);
            btnOk.ForeColor = Color.White;
            btnOk.FlatStyle = FlatStyle.Flat;
            btnOk.FlatAppearance.BorderSize = 0;
            btnOk.Font = new Font("Segoe UI Semibold", 9F);
            btnOk.Cursor = Cursors.Hand;
            btnOk.Click += (s, e) =>
            {
                if (string.IsNullOrEmpty(this.ProfileName))
                {
                    MessageBox.Show(this, "Please enter a profile name.", "Profile Name Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                this.DialogResult = DialogResult.OK;
                this.Close();
            };
            this.Controls.Add(btnOk);

            Button btnCancel = new Button();
            btnCancel.Text = "Cancel";
            btnCancel.DialogResult = DialogResult.Cancel;
            btnCancel.Location = new Point(326, 98);
            btnCancel.Size = new Size(80, 32);
            btnCancel.BackColor = btnBg;
            btnCancel.ForeColor = textPrimary;
            btnCancel.FlatStyle = FlatStyle.Flat;
            btnCancel.FlatAppearance.BorderColor = btnBorder;
            btnCancel.Cursor = Cursors.Hand;
            this.Controls.Add(btnCancel);

            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;
        }
    }

    // -------------------------------------------------------------
    // STARTUP DOMAIN PROFILE & CREDENTIAL PROMPT
    // Shown when plugged into a foreign domain without saved creds
    // OR when no Active Directory domain could be auto-detected.
    // -------------------------------------------------------------
    public class DomainSetupPromptDialog : Form
    {
        private DomainProfileStore _store;
        private DomainProfile _existingProfile;
        private string _joinedDomain;
        private string _sessionMasterPassphrase;

        private ComboBox _cboExisting;
        private TextBox _txtProfileName;
        private TextBox _txtDomain;
        private TextBox _txtUsername;
        private TextBox _txtPassword;
        private CheckBox _chkSaveEncrypted;
        private CheckBox _chkShowPassword;

        public DomainProfile ResultProfile { get; private set; }
        public string TargetDomain { get; private set; }
        public string Username { get; private set; }
        public string Password { get; private set; }
        public bool LoadedFromVault { get; private set; }
        public bool UseLocalIntegratedAuth { get; private set; }

        public DomainSetupPromptDialog(
            DomainProfileStore store,
            string pluggedDomain,
            string joinedDomain,
            DomainProfile existingProfile,
            string sessionMasterPassphrase,
            bool darkMode)
        {
            _store = store ?? new DomainProfileStore();
            _existingProfile = existingProfile;
            _joinedDomain = joinedDomain ?? "";
            _sessionMasterPassphrase = sessionMasterPassphrase ?? "";

            bool hasDetected = !string.IsNullOrEmpty(pluggedDomain);
            this.Text = hasDetected
                ? string.Format("Create Profile for '{0}'", pluggedDomain)
                : "No Domain Detected - Connect & Save Profile";
            this.Size = new Size(575, _store.Profiles.Count > 0 ? 450 : 395);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color surface = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color inputBg = darkMode ? Color.FromArgb(15, 23, 42) : Color.White;
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            int panelHeight = _store.Profiles.Count > 0 ? 344 : 288;
            Panel panel = new Panel();
            panel.Location = new Point(14, 14);
            panel.Size = new Size(531, panelHeight);
            panel.BackColor = surface;
            panel.BorderStyle = BorderStyle.FixedSingle;

            Label lblHead = new Label();
            lblHead.UseMnemonic = false;
            lblHead.Text = hasDetected
                ? string.Format("New Network Domain Detected: {0}", pluggedDomain)
                : "Could Not Automatically Find an Active Directory Domain";
            lblHead.Font = new Font("Segoe UI Semibold", 10F);
            lblHead.ForeColor = darkMode ? Color.FromArgb(56, 189, 248) : Color.FromArgb(2, 132, 199);
            lblHead.Location = new Point(14, 12);
            lblHead.AutoSize = true;
            panel.Controls.Add(lblHead);

            Label lblExplain = new Label();
            lblExplain.UseMnemonic = false;
            if (hasDetected)
            {
                if (_existingProfile != null)
                {
                    lblExplain.Text = string.Format("Matched saved profile '{0}' ({1}), but no stored password was found.\r\nEnter password below to connect and save it with Windows User Protection.", _existingProfile.Name, pluggedDomain);
                }
                else
                {
                    string joinedNote = !string.IsNullOrEmpty(_joinedDomain)
                        ? string.Format("Your computer is joined to '{0}', which differs from '{1}'.\r\n", _joinedDomain, pluggedDomain)
                        : "Your computer is not joined to this domain.\r\n";
                    lblExplain.Text = joinedNote + "Create a profile and enter credentials to save them encrypted for automatic login next time.";
                }
            }
            else
            {
                lblExplain.Text = "No reachable Active Directory domain was found on your current network adapter.\r\n" +
                                 "Enter a target domain/DC and credentials below, or pick an existing saved profile.";
            }
            lblExplain.Font = new Font("Segoe UI", 8.5F);
            lblExplain.ForeColor = textSecondary;
            lblExplain.Location = new Point(14, 36);
            lblExplain.AutoSize = true;
            panel.Controls.Add(lblExplain);

            int yOffset = 82;
            if (_store.Profiles.Count > 0)
            {
                Label lblPick = new Label();
                lblPick.UseMnemonic = false;
                lblPick.Text = "Load Existing Saved Profile (optional):";
                lblPick.Location = new Point(14, yOffset);
                lblPick.AutoSize = true;
                lblPick.ForeColor = textPrimary;
                panel.Controls.Add(lblPick);

                _cboExisting = new ComboBox();
                _cboExisting.Location = new Point(16, yOffset + 20);
                _cboExisting.Size = new Size(498, 24);
                _cboExisting.DropDownStyle = ComboBoxStyle.DropDownList;
                _cboExisting.BackColor = inputBg;
                _cboExisting.ForeColor = textPrimary;
                _cboExisting.Items.Add("-- Create New Profile --");
                int preselectIdx = 0;
                foreach (DomainProfile dp in _store.Profiles)
                {
                    int addedIdx = _cboExisting.Items.Add(dp);
                    if (_existingProfile != null && string.Equals(dp.Id, _existingProfile.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        preselectIdx = addedIdx;
                    }
                }
                _cboExisting.SelectedIndex = preselectIdx;
                _cboExisting.SelectedIndexChanged += (s, e) => OnExistingSelected();
                panel.Controls.Add(_cboExisting);
                yOffset += 56;
            }

            Label lblProfName = new Label();
            lblProfName.UseMnemonic = false;
            lblProfName.Text = "Profile Name (e.g. Client Site - Contoso):";
            lblProfName.Location = new Point(14, yOffset);
            lblProfName.AutoSize = true;
            lblProfName.ForeColor = textPrimary;
            panel.Controls.Add(lblProfName);

            _txtProfileName = new TextBox();
            _txtProfileName.Location = new Point(16, yOffset + 20);
            _txtProfileName.Size = new Size(242, 23);
            _txtProfileName.Text = existingProfile != null ? existingProfile.Name : (pluggedDomain ?? "");
            _txtProfileName.BackColor = inputBg;
            _txtProfileName.ForeColor = textPrimary;
            panel.Controls.Add(_txtProfileName);

            Label lblDom = new Label();
            lblDom.UseMnemonic = false;
            lblDom.Text = "Target Domain / DC:";
            lblDom.Location = new Point(272, yOffset);
            lblDom.AutoSize = true;
            lblDom.ForeColor = textPrimary;
            panel.Controls.Add(lblDom);

            _txtDomain = new TextBox();
            _txtDomain.Location = new Point(274, yOffset + 20);
            _txtDomain.Size = new Size(240, 23);
            _txtDomain.Text = existingProfile != null && !string.IsNullOrEmpty(existingProfile.TargetDomain)
                ? existingProfile.TargetDomain
                : (pluggedDomain ?? "");
            _txtDomain.BackColor = inputBg;
            _txtDomain.ForeColor = textPrimary;
            panel.Controls.Add(_txtDomain);

            yOffset += 54;

            Label lblUsr = new Label();
            lblUsr.UseMnemonic = false;
            lblUsr.Text = "Admin Username (DOMAIN\\user or user):";
            lblUsr.Location = new Point(14, yOffset);
            lblUsr.AutoSize = true;
            lblUsr.ForeColor = textPrimary;
            panel.Controls.Add(lblUsr);

            _txtUsername = new TextBox();
            _txtUsername.Location = new Point(16, yOffset + 20);
            _txtUsername.Size = new Size(242, 23);
            _txtUsername.Text = existingProfile != null ? (existingProfile.AdminUsername ?? "") : "";
            _txtUsername.BackColor = inputBg;
            _txtUsername.ForeColor = textPrimary;
            panel.Controls.Add(_txtUsername);

            Label lblPwd = new Label();
            lblPwd.UseMnemonic = false;
            lblPwd.Text = "Password:";
            lblPwd.Location = new Point(272, yOffset);
            lblPwd.AutoSize = true;
            lblPwd.ForeColor = textPrimary;
            panel.Controls.Add(lblPwd);

            _txtPassword = new TextBox();
            _txtPassword.Location = new Point(274, yOffset + 20);
            _txtPassword.Size = new Size(240, 23);
            _txtPassword.UseSystemPasswordChar = true;
            _txtPassword.BackColor = inputBg;
            _txtPassword.ForeColor = textPrimary;
            panel.Controls.Add(_txtPassword);

            yOffset += 54;

            _chkSaveEncrypted = new CheckBox();
            _chkSaveEncrypted.UseMnemonic = false;
            _chkSaveEncrypted.Text = "Save & protect credentials for automatic login (Windows User Protection)";
            _chkSaveEncrypted.Location = new Point(16, yOffset);
            _chkSaveEncrypted.AutoSize = true;
            _chkSaveEncrypted.ForeColor = textPrimary;
            _chkSaveEncrypted.Checked = true;
            panel.Controls.Add(_chkSaveEncrypted);

            _chkShowPassword = new CheckBox();
            _chkShowPassword.UseMnemonic = false;
            _chkShowPassword.Text = "Show password";
            _chkShowPassword.Location = new Point(274, yOffset + 24);
            _chkShowPassword.AutoSize = true;
            _chkShowPassword.ForeColor = textSecondary;
            _chkShowPassword.CheckedChanged += (s, e) => _txtPassword.UseSystemPasswordChar = !_chkShowPassword.Checked;
            panel.Controls.Add(_chkShowPassword);

            this.Controls.Add(panel);

            int btnY = panel.Bottom + 14;
            Button btnSave = new Button();
            btnSave.UseMnemonic = false;
            btnSave.Text = "Save Profile & Connect";
            btnSave.Location = new Point(256, btnY);
            btnSave.Size = new Size(176, 36);
            btnSave.BackColor = Color.FromArgb(37, 99, 235);
            btnSave.ForeColor = Color.White;
            btnSave.FlatStyle = FlatStyle.Flat;
            btnSave.FlatAppearance.BorderSize = 0;
            btnSave.Font = new Font("Segoe UI Semibold", 9F);
            btnSave.Cursor = Cursors.Hand;
            btnSave.Click += (s, e) => SaveAndConnect();
            this.Controls.Add(btnSave);

            Button btnSkip = new Button();
            btnSkip.Text = "Skip / Cancel";
            btnSkip.DialogResult = DialogResult.Cancel;
            btnSkip.Location = new Point(440, btnY);
            btnSkip.Size = new Size(105, 36);
            btnSkip.BackColor = btnBg;
            btnSkip.ForeColor = textSecondary;
            btnSkip.FlatStyle = FlatStyle.Flat;
            btnSkip.FlatAppearance.BorderColor = btnBorder;
            btnSkip.Cursor = Cursors.Hand;
            this.Controls.Add(btnSkip);

            this.AcceptButton = btnSave;
            this.CancelButton = btnSkip;
        }

        private void OnExistingSelected()
        {
            if (_cboExisting == null) return;
            DomainProfile selected = _cboExisting.SelectedItem as DomainProfile;
            if (selected != null)
            {
                _existingProfile = selected;
                _txtProfileName.Text = selected.Name ?? "";
                _txtDomain.Text = selected.TargetDomain ?? "";
                _txtUsername.Text = selected.AdminUsername ?? "";
                _txtPassword.Text = "";
            }
            else
            {
                _existingProfile = null;
            }
        }

        private void SaveAndConnect()
        {
            string pName = (_txtProfileName.Text ?? "").Trim();
            string dom = (_txtDomain.Text ?? "").Trim();
            string usr = (_txtUsername.Text ?? "").Trim();
            string pwd = _txtPassword.Text ?? "";

            if (!DomainProfileManager.IsValidRemoteTarget(dom))
            {
                MessageBox.Show(this, "Please enter a valid Target Domain or Domain Controller hostname.", "Domain Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            // If user entered their own joined domain and left credentials empty, automatically use local Windows session
            if (!string.IsNullOrEmpty(_joinedDomain) &&
                DomainProfileManager.DomainsMatch(dom, _joinedDomain) &&
                string.IsNullOrEmpty(usr) &&
                string.IsNullOrEmpty(pwd))
            {
                this.ResultProfile = null;
                this.TargetDomain = dom;
                this.Username = "";
                this.Password = null;
                this.LoadedFromVault = false;
                this.UseLocalIntegratedAuth = true;
                this.DialogResult = DialogResult.OK;
                this.Close();
                return;
            }

            if (string.IsNullOrEmpty(usr))
            {
                MessageBox.Show(this, "Please enter an Admin Username.", "Username Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            DomainProfile target = _existingProfile;
            if (target == null)
            {
                target = DomainProfileManager.CreateProfile(_store, string.IsNullOrEmpty(pName) ? dom : pName, dom, usr, true);
            }
            else
            {
                target.Name = string.IsNullOrEmpty(pName) ? dom : pName;
                target.TargetDomain = dom;
                target.TargetServer = dom;
                target.AdminUsername = usr;
                target.UseExplicitCreds = true;
                target.LastUsedUtc = DateTime.UtcNow.ToString("o");
                DomainProfileManager.SaveProfiles(_store);
            }

            string effectivePwd = pwd;
            bool loadedVault = false;

            if (!string.IsNullOrEmpty(pwd))
            {
                if (_chkSaveEncrypted.Checked)
                {
                    try
                    {
                        DomainProfileManager.SaveProfileCredentialVault(target, dom, dom, usr, pwd, _sessionMasterPassphrase);
                        loadedVault = true;
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show(this, "Could not encrypt/save credentials: " + ex.Message, "Vault Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            }
            else
            {
                CredentialHealthMeta hm = DomainProfileManager.GetCredentialHealthMeta(target);
                if (hm.HasSavedCred)
                {
                    UnwrappedCredentialResult unwrapped = DomainProfileManager.UnprotectProfileCredentialVault(target, _sessionMasterPassphrase);
                    if (unwrapped.Success &&
                        DomainProfileManager.DomainsMatch(unwrapped.TargetDomain, dom) &&
                        string.Equals(unwrapped.Username ?? "", usr, StringComparison.OrdinalIgnoreCase))
                    {
                        effectivePwd = unwrapped.Password;
                        loadedVault = true;
                    }
                    else
                    {
                        MessageBox.Show(this, (unwrapped.Error ?? "The saved credentials belong to a different domain or username.") + "\r\nPlease enter your password.", "Password Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                }
                else
                {
                    MessageBox.Show(this, "Please enter a password for '" + usr + "'.", "Password Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }

            this.ResultProfile = target;
            this.TargetDomain = dom;
            this.Username = usr;
            this.Password = effectivePwd;
            this.LoadedFromVault = loadedVault;
            this.UseLocalIntegratedAuth = false;
            this.DialogResult = DialogResult.OK;
            this.Close();
        }
    }

    // -------------------------------------------------------------
    // STARTUP MASTER PASSPHRASE UNLOCK GATE (MAX 2 ATTEMPTS)
    // -------------------------------------------------------------
    public class StartupMasterPassphraseGateDialog : Form
    {
        private MasterVaultMeta _meta;
        private TextBox _txtPass;
        private Label _lblError;
        private CheckBox _chkShow;
        private int _attempts = 0;

        public string EnteredPassphrase { get { return _txtPass.Text; } }

        public StartupMasterPassphraseGateDialog(MasterVaultMeta meta, bool darkMode)
        {
            _meta = meta;
            this.Text = "Account Lockout Helper - Unlock Encrypted Vault";
            this.Size = new Size(470, 260);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color inputBg = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            Label lblTitle = new Label();
            lblTitle.UseMnemonic = false;
            lblTitle.Text = "Master Passphrase Required";
            lblTitle.Font = new Font("Segoe UI", 11F, FontStyle.Bold);
            lblTitle.ForeColor = textPrimary;
            lblTitle.Location = new Point(18, 14);
            lblTitle.AutoSize = true;
            this.Controls.Add(lblTitle);

            Label lblSub = new Label();
            lblSub.UseMnemonic = false;
            lblSub.Text = "Enter your Master Passphrase to unlock protected domain credentials\r\n(maximum 2 attempts before application exit).";
            lblSub.Font = new Font("Segoe UI", 8.5F);
            lblSub.ForeColor = textSecondary;
            lblSub.Location = new Point(18, 40);
            lblSub.AutoSize = true;
            this.Controls.Add(lblSub);

            _txtPass = new TextBox();
            _txtPass.Location = new Point(20, 82);
            _txtPass.Size = new Size(414, 24);
            _txtPass.UseSystemPasswordChar = true;
            _txtPass.BackColor = inputBg;
            _txtPass.ForeColor = textPrimary;
            this.Controls.Add(_txtPass);

            _chkShow = new CheckBox();
            _chkShow.Text = "Show passphrase";
            _chkShow.Location = new Point(20, 112);
            _chkShow.AutoSize = true;
            _chkShow.ForeColor = textSecondary;
            _chkShow.CheckedChanged += (s, e) => _txtPass.UseSystemPasswordChar = !_chkShow.Checked;
            this.Controls.Add(_chkShow);

            _lblError = new Label();
            _lblError.UseMnemonic = false;
            _lblError.Text = "";
            _lblError.Font = new Font("Segoe UI Semibold", 8.5F);
            _lblError.ForeColor = Color.FromArgb(220, 38, 38);
            _lblError.Location = new Point(20, 140);
            _lblError.Size = new Size(414, 20);
            this.Controls.Add(_lblError);

            Button btnWipe = new Button();
            btnWipe.UseMnemonic = false;
            btnWipe.Text = "Reset Saved...";
            btnWipe.Location = new Point(20, 172);
            btnWipe.Size = new Size(145, 34);
            btnWipe.BackColor = btnBg;
            btnWipe.ForeColor = Color.FromArgb(220, 38, 38);
            btnWipe.FlatStyle = FlatStyle.Flat;
            btnWipe.FlatAppearance.BorderColor = btnBorder;
            btnWipe.Font = new Font("Segoe UI Semibold", 8.5F);
            btnWipe.Cursor = Cursors.Hand;
            btnWipe.Click += (s, e) =>
            {
                DialogResult confirm = MessageBox.Show(
                    this,
                    "RESET SAVED CREDENTIALS:\r\n\r\n" +
                    "This will permanently clear your Master Passphrase configuration and remove all saved domain passwords across every profile.\r\n\r\n" +
                    "Profile names and domain hostnames will remain intact. Continue?",
                    "Confirm Reset Saved Credentials",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2);
                if (confirm == DialogResult.Yes)
                {
                    DomainProfileStore tmpStore = DomainProfileManager.LoadProfiles("", "");
                    DomainProfileManager.ClearAllSavedCredentials(tmpStore);
                    _txtPass.Text = "";
                    this.DialogResult = DialogResult.OK;
                    this.Close();
                }
            };
            this.Controls.Add(btnWipe);

            Button btnUnlock = new Button();
            btnUnlock.Text = "Unlock";
            btnUnlock.Location = new Point(242, 172);
            btnUnlock.Size = new Size(96, 34);
            btnUnlock.BackColor = Color.FromArgb(37, 99, 235);
            btnUnlock.ForeColor = Color.White;
            btnUnlock.FlatStyle = FlatStyle.Flat;
            btnUnlock.FlatAppearance.BorderSize = 0;
            btnUnlock.Font = new Font("Segoe UI Semibold", 9F);
            btnUnlock.Cursor = Cursors.Hand;
            btnUnlock.Click += (s, e) => VerifyAttempt();
            this.Controls.Add(btnUnlock);

            Button btnExit = new Button();
            btnExit.Text = "Exit";
            btnExit.DialogResult = DialogResult.Cancel;
            btnExit.Location = new Point(348, 172);
            btnExit.Size = new Size(86, 34);
            btnExit.BackColor = btnBg;
            btnExit.ForeColor = textPrimary;
            btnExit.FlatStyle = FlatStyle.Flat;
            btnExit.FlatAppearance.BorderColor = btnBorder;
            btnExit.Cursor = Cursors.Hand;
            this.Controls.Add(btnExit);

            this.AcceptButton = btnUnlock;
            this.CancelButton = btnExit;
        }

        private void VerifyAttempt()
        {
            if (DomainProfileManager.TestMasterPassphrase(_meta, _txtPass.Text))
            {
                this.DialogResult = DialogResult.OK;
                this.Close();
                return;
            }

            _attempts++;
            _txtPass.Clear();
            _txtPass.Focus();
            if (_attempts >= 2)
            {
                MessageBox.Show(this, "Master Passphrase verification failed twice. Closing application for security.", "Vault Locked", MessageBoxButtons.OK, MessageBoxIcon.Error);
                this.DialogResult = DialogResult.Cancel;
                this.Close();
                return;
            }

            _lblError.Text = "Incorrect passphrase (Attempt 1 of 2 failed). One attempt remaining.";
        }
    }

    // -------------------------------------------------------------
    // MASTER PASSPHRASE MANAGEMENT & DEDICATED ACTION PROMPTS
    // -------------------------------------------------------------
    public class ChangePassphrasePromptDialog : Form
    {
        private DomainProfileStore _store;
        private bool _hasExisting;
        private TextBox _txtCurrent;
        private TextBox _txtNew;
        private TextBox _txtConfirm;
        private CheckBox _chkShow;

        public string NewPassphrase { get; private set; }
        public int RewrappedCount { get; private set; }

        public ChangePassphrasePromptDialog(DomainProfileStore store, bool hasExisting, bool darkMode)
        {
            _store = store;
            _hasExisting = hasExisting;
            NewPassphrase = "";

            this.Text = hasExisting ? "Change Master Passphrase" : "Set Master Passphrase";
            this.Size = new Size(460, hasExisting ? 305 : 248);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color inputBg = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            int y = 16;
            if (hasExisting)
            {
                Label lblCur = new Label();
                lblCur.UseMnemonic = false;
                lblCur.Text = "Current Master Passphrase:";
                lblCur.Location = new Point(18, y);
                lblCur.AutoSize = true;
                lblCur.ForeColor = textPrimary;
                this.Controls.Add(lblCur);

                _txtCurrent = new TextBox();
                _txtCurrent.Location = new Point(20, y + 20);
                _txtCurrent.Size = new Size(406, 23);
                _txtCurrent.UseSystemPasswordChar = true;
                _txtCurrent.BackColor = inputBg;
                _txtCurrent.ForeColor = textPrimary;
                this.Controls.Add(_txtCurrent);
                y += 54;
            }

            Label lblNew = new Label();
            lblNew.UseMnemonic = false;
            lblNew.Text = hasExisting ? "New Master Passphrase (min 6 chars):" : "Master Passphrase (min 6 chars):";
            lblNew.Location = new Point(18, y);
            lblNew.AutoSize = true;
            lblNew.ForeColor = textPrimary;
            this.Controls.Add(lblNew);

            _txtNew = new TextBox();
            _txtNew.Location = new Point(20, y + 20);
            _txtNew.Size = new Size(406, 23);
            _txtNew.UseSystemPasswordChar = true;
            _txtNew.BackColor = inputBg;
            _txtNew.ForeColor = textPrimary;
            this.Controls.Add(_txtNew);
            y += 54;

            Label lblConf = new Label();
            lblConf.UseMnemonic = false;
            lblConf.Text = "Confirm New Master Passphrase:";
            lblConf.Location = new Point(18, y);
            lblConf.AutoSize = true;
            lblConf.ForeColor = textPrimary;
            this.Controls.Add(lblConf);

            _txtConfirm = new TextBox();
            _txtConfirm.Location = new Point(20, y + 20);
            _txtConfirm.Size = new Size(406, 23);
            _txtConfirm.UseSystemPasswordChar = true;
            _txtConfirm.BackColor = inputBg;
            _txtConfirm.ForeColor = textPrimary;
            this.Controls.Add(_txtConfirm);
            y += 48;

            _chkShow = new CheckBox();
            _chkShow.Text = "Show passphrases";
            _chkShow.Location = new Point(20, y);
            _chkShow.AutoSize = true;
            _chkShow.ForeColor = textSecondary;
            _chkShow.CheckedChanged += (s, e) =>
            {
                bool hide = !_chkShow.Checked;
                if (_txtCurrent != null) _txtCurrent.UseSystemPasswordChar = hide;
                _txtNew.UseSystemPasswordChar = hide;
                _txtConfirm.UseSystemPasswordChar = hide;
            };
            this.Controls.Add(_chkShow);

            int btnY = y + 32;
            Button btnSave = new Button();
            btnSave.Text = hasExisting ? "Save Passphrase" : "Enable Passphrase";
            btnSave.Location = new Point(206, btnY);
            btnSave.Size = new Size(130, 32);
            btnSave.BackColor = Color.FromArgb(37, 99, 235);
            btnSave.ForeColor = Color.White;
            btnSave.FlatStyle = FlatStyle.Flat;
            btnSave.FlatAppearance.BorderSize = 0;
            btnSave.Font = new Font("Segoe UI Semibold", 9F);
            btnSave.Cursor = Cursors.Hand;
            btnSave.Click += (s, e) => SubmitPassphrase();
            this.Controls.Add(btnSave);

            Button btnCancel = new Button();
            btnCancel.Text = "Cancel";
            btnCancel.DialogResult = DialogResult.Cancel;
            btnCancel.Location = new Point(342, btnY);
            btnCancel.Size = new Size(84, 32);
            btnCancel.BackColor = btnBg;
            btnCancel.ForeColor = textPrimary;
            btnCancel.FlatStyle = FlatStyle.Flat;
            btnCancel.FlatAppearance.BorderColor = btnBorder;
            btnCancel.Cursor = Cursors.Hand;
            this.Controls.Add(btnCancel);

            this.AcceptButton = btnSave;
            this.CancelButton = btnCancel;
        }

        private void SubmitPassphrase()
        {
            string cur = _txtCurrent != null ? _txtCurrent.Text : "";
            string np = _txtNew.Text;

            if (_hasExisting && string.IsNullOrEmpty(cur))
            {
                MessageBox.Show(this, "Please enter your current Master Passphrase.", "Current Passphrase Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(np) || np.Length < 6)
            {
                MessageBox.Show(this, "New Master Passphrase must be at least 6 characters.", "Invalid Passphrase", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (!string.Equals(np, _txtConfirm.Text, StringComparison.Ordinal))
            {
                MessageBox.Show(this, "New passphrase and confirmation do not match.", "Mismatch", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                RewrappedCount = DomainProfileManager.SetMasterPassphrase(_store, np, cur);
                NewPassphrase = np;
                this.DialogResult = DialogResult.OK;
                this.Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Passphrase Verification Failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }

    public class RemovePassphraseConfirmDialog : Form
    {
        private DomainProfileStore _store;
        private TextBox _txtCurrent;
        private CheckBox _chkShow;

        public int MigratedCount { get; private set; }

        public RemovePassphraseConfirmDialog(DomainProfileStore store, bool darkMode)
        {
            _store = store;

            this.Text = "Remove Master Passphrase (Keep Creds)";
            this.Size = new Size(490, 290);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color surface = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color inputBg = darkMode ? Color.FromArgb(15, 23, 42) : Color.White;
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            Panel infoPanel = new Panel();
            infoPanel.Location = new Point(16, 14);
            infoPanel.Size = new Size(442, 96);
            infoPanel.BackColor = surface;
            infoPanel.BorderStyle = BorderStyle.FixedSingle;

            Label lblExplain = new Label();
            lblExplain.UseMnemonic = false;
            lblExplain.Location = new Point(12, 10);
            lblExplain.Size = new Size(418, 76);
            lblExplain.ForeColor = textPrimary;
            lblExplain.Text =
                "Removing the Master Passphrase disables the application startup password lock while keeping all saved domain credentials encrypted on disk using Windows User Protection (ProtectedData CurrentUser).\r\n\r\n" +
                "Are you sure you want to remove the Master Passphrase?";
            infoPanel.Controls.Add(lblExplain);
            this.Controls.Add(infoPanel);

            Label lblCur = new Label();
            lblCur.UseMnemonic = false;
            lblCur.Text = "Enter Current Master Passphrase to confirm:";
            lblCur.Location = new Point(16, 124);
            lblCur.AutoSize = true;
            lblCur.ForeColor = textPrimary;
            this.Controls.Add(lblCur);

            _txtCurrent = new TextBox();
            _txtCurrent.Location = new Point(18, 144);
            _txtCurrent.Size = new Size(440, 23);
            _txtCurrent.UseSystemPasswordChar = true;
            _txtCurrent.BackColor = inputBg;
            _txtCurrent.ForeColor = textPrimary;
            this.Controls.Add(_txtCurrent);

            _chkShow = new CheckBox();
            _chkShow.Text = "Show password";
            _chkShow.Location = new Point(18, 174);
            _chkShow.AutoSize = true;
            _chkShow.ForeColor = textSecondary;
            _chkShow.CheckedChanged += (s, e) => _txtCurrent.UseSystemPasswordChar = !_chkShow.Checked;
            this.Controls.Add(_chkShow);

            Button btnConfirm = new Button();
            btnConfirm.UseMnemonic = false;
            btnConfirm.Text = "Remove Passphrase";
            btnConfirm.Location = new Point(216, 206);
            btnConfirm.Size = new Size(148, 34);
            btnConfirm.BackColor = Color.FromArgb(37, 99, 235);
            btnConfirm.ForeColor = Color.White;
            btnConfirm.FlatStyle = FlatStyle.Flat;
            btnConfirm.FlatAppearance.BorderSize = 0;
            btnConfirm.Font = new Font("Segoe UI Semibold", 9F);
            btnConfirm.Cursor = Cursors.Hand;
            btnConfirm.Click += (s, e) => ConfirmRemoval();
            this.Controls.Add(btnConfirm);

            Button btnCancel = new Button();
            btnCancel.Text = "Cancel";
            btnCancel.DialogResult = DialogResult.Cancel;
            btnCancel.Location = new Point(372, 206);
            btnCancel.Size = new Size(86, 34);
            btnCancel.BackColor = btnBg;
            btnCancel.ForeColor = textPrimary;
            btnCancel.FlatStyle = FlatStyle.Flat;
            btnCancel.FlatAppearance.BorderColor = btnBorder;
            btnCancel.Cursor = Cursors.Hand;
            this.Controls.Add(btnCancel);

            this.AcceptButton = btnConfirm;
            this.CancelButton = btnCancel;
        }

        private void ConfirmRemoval()
        {
            string cur = _txtCurrent.Text;
            if (string.IsNullOrEmpty(cur))
            {
                MessageBox.Show(this, "Please enter your current Master Passphrase to confirm removal.", "Password Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            try
            {
                MigratedCount = DomainProfileManager.RemoveMasterPassphraseKeepCreds(_store, cur);
                this.DialogResult = DialogResult.OK;
                this.Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Verification Failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }

    public class ResetAppConfirmDialog : Form
    {
        public ResetAppConfirmDialog(bool darkMode)
        {
            this.Text = "Confirm Complete Application Reset";
            this.Size = new Size(510, 295);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color inputBg = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            TextBox txtNotice = new TextBox();
            txtNotice.Multiline = true;
            txtNotice.ReadOnly = true;
            txtNotice.BorderStyle = BorderStyle.FixedSingle;
            txtNotice.BackColor = inputBg;
            txtNotice.ForeColor = textPrimary;
            txtNotice.Font = new Font("Segoe UI", 9F);
            txtNotice.Location = new Point(18, 16);
            txtNotice.Size = new Size(458, 146);
            txtNotice.TabStop = false;
            txtNotice.Text =
                "APPLICATION DATA ERASURE NOTICE\r\n\r\n" +
                "Executing this action will permanently delete all information saved within Account Lockout Helper. " +
                "Specifically, it will remove the Master Passphrase lock configuration, permanently erase all saved domain profiles, " +
                "purge every protected credential vault, and clear all saved connection preferences from local storage.\r\n\r\n" +
                "This operation is permanent and cannot be reversed.";
            this.Controls.Add(txtNotice);

            Label lblSure = new Label();
            lblSure.UseMnemonic = false;
            lblSure.Text = "ARE YOU SURE?";
            lblSure.Font = new Font("Segoe UI", 11F, FontStyle.Bold);
            lblSure.ForeColor = Color.FromArgb(220, 38, 38);
            lblSure.Location = new Point(18, 174);
            lblSure.AutoSize = true;
            this.Controls.Add(lblSure);

            Button btnYes = new Button();
            btnYes.Text = "Yes";
            btnYes.DialogResult = DialogResult.Yes;
            btnYes.Location = new Point(282, 206);
            btnYes.Size = new Size(92, 34);
            btnYes.BackColor = Color.FromArgb(185, 28, 28);
            btnYes.ForeColor = Color.White;
            btnYes.FlatStyle = FlatStyle.Flat;
            btnYes.FlatAppearance.BorderSize = 0;
            btnYes.Font = new Font("Segoe UI Semibold", 9F);
            btnYes.Cursor = Cursors.Hand;
            this.Controls.Add(btnYes);

            Button btnNo = new Button();
            btnNo.Text = "No";
            btnNo.DialogResult = DialogResult.No;
            btnNo.Location = new Point(384, 206);
            btnNo.Size = new Size(92, 34);
            btnNo.BackColor = btnBg;
            btnNo.ForeColor = textPrimary;
            btnNo.FlatStyle = FlatStyle.Flat;
            btnNo.FlatAppearance.BorderColor = btnBorder;
            btnNo.Font = new Font("Segoe UI Semibold", 9F);
            btnNo.Cursor = Cursors.Hand;
            this.Controls.Add(btnNo);

            this.AcceptButton = btnNo;
            this.CancelButton = btnNo;
        }
    }

    public class MasterPassphraseDialog : Form
    {
        private DomainProfileStore _store;
        private bool _darkMode;
        private Label _lblStatus;
        public string UpdatedSessionPassphrase { get; private set; }
        public bool AppWasReset { get; private set; }

        public MasterPassphraseDialog(DomainProfileStore store, string currentSessionPassphrase, bool darkMode)
        {
            _store = store;
            _darkMode = darkMode;
            UpdatedSessionPassphrase = currentSessionPassphrase ?? "";
            AppWasReset = false;

            MasterVaultMeta meta = DomainProfileManager.GetMasterVaultMeta();
            bool enabled = meta.Enabled;

            this.Text = "Master Passphrase & App Security";
            this.Size = new Size(560, 260);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color surface = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            Panel panel = new Panel();
            panel.Location = new Point(14, 14);
            panel.Size = new Size(516, 132);
            panel.BackColor = surface;
            panel.BorderStyle = BorderStyle.FixedSingle;

            _lblStatus = new Label();
            _lblStatus.UseMnemonic = false;
            _lblStatus.Font = new Font("Segoe UI Semibold", 9.5F);
            _lblStatus.Location = new Point(14, 12);
            _lblStatus.AutoSize = true;
            _lblStatus.Text = enabled
                ? "Status: ENABLED (Startup Passphrase Lock + Windows ProtectedData)"
                : "Status: Passphrase OFF (Creds protected by Windows User Protection)";
            _lblStatus.ForeColor = enabled
                ? (darkMode ? Color.FromArgb(74, 222, 128) : Color.FromArgb(22, 163, 74))
                : textSecondary;
            panel.Controls.Add(_lblStatus);

            Label lblExplain = new Label();
            lblExplain.UseMnemonic = false;
            lblExplain.Location = new Point(14, 42);
            lblExplain.Size = new Size(488, 76);
            lblExplain.Font = new Font("Segoe UI", 8.5F);
            lblExplain.ForeColor = textSecondary;
            lblExplain.Text = enabled
                ? "Your saved domain passwords are protected by both your Windows account (DPAPI CurrentUser) and an additional PBKDF2 passphrase derivation layer, and a passphrase is required whenever the application launches.\r\n\r\nSelect an action below to manage your passphrase or reset all saved app data."
                : "Even without a Master Passphrase, saved domain passwords are encrypted on disk using Windows User Protection (ProtectedData CurrentUser).\r\n\r\nEnabling a Master Passphrase adds an app launch password gate and an extra PBKDF2 security layer on top of your saved domain credentials.";
            panel.Controls.Add(lblExplain);

            this.Controls.Add(panel);

            int btnY = panel.Bottom + 16;

            if (enabled)
            {
                Button btnChange = new Button();
                btnChange.UseMnemonic = false;
                btnChange.Text = "Change Passphrase";
                btnChange.Location = new Point(14, btnY);
                btnChange.Size = new Size(134, 34);
                btnChange.BackColor = Color.FromArgb(37, 99, 235);
                btnChange.ForeColor = Color.White;
                btnChange.FlatStyle = FlatStyle.Flat;
                btnChange.FlatAppearance.BorderSize = 0;
                btnChange.Font = new Font("Segoe UI Semibold", 8.5F);
                btnChange.Cursor = Cursors.Hand;
                btnChange.Click += (s, e) => OpenChangePrompt(true);
                this.Controls.Add(btnChange);

                Button btnRemove = new Button();
                btnRemove.UseMnemonic = false;
                btnRemove.Text = "Remove Passphrase (Keep Creds)";
                btnRemove.Location = new Point(156, btnY);
                btnRemove.Size = new Size(192, 34);
                btnRemove.BackColor = btnBg;
                btnRemove.ForeColor = textPrimary;
                btnRemove.FlatStyle = FlatStyle.Flat;
                btnRemove.FlatAppearance.BorderColor = btnBorder;
                btnRemove.Font = new Font("Segoe UI Semibold", 8.25F);
                btnRemove.Cursor = Cursors.Hand;
                btnRemove.Click += (s, e) => OpenRemoveConfirm();
                this.Controls.Add(btnRemove);

                Button btnReset = new Button();
                btnReset.UseMnemonic = false;
                btnReset.Text = "Reset App";
                btnReset.Location = new Point(356, btnY);
                btnReset.Size = new Size(92, 34);
                btnReset.BackColor = Color.FromArgb(185, 28, 28);
                btnReset.ForeColor = Color.White;
                btnReset.FlatStyle = FlatStyle.Flat;
                btnReset.FlatAppearance.BorderSize = 0;
                btnReset.Font = new Font("Segoe UI Semibold", 8.5F);
                btnReset.Cursor = Cursors.Hand;
                btnReset.Click += (s, e) => OpenResetConfirm();
                this.Controls.Add(btnReset);

                Button btnClose = new Button();
                btnClose.Text = "Close";
                btnClose.DialogResult = DialogResult.Cancel;
                btnClose.Location = new Point(456, btnY);
                btnClose.Size = new Size(74, 34);
                btnClose.BackColor = btnBg;
                btnClose.ForeColor = textPrimary;
                btnClose.FlatStyle = FlatStyle.Flat;
                btnClose.FlatAppearance.BorderColor = btnBorder;
                btnClose.Cursor = Cursors.Hand;
                this.Controls.Add(btnClose);

                this.AcceptButton = btnChange;
                this.CancelButton = btnClose;
            }
            else
            {
                Button btnSet = new Button();
                btnSet.UseMnemonic = false;
                btnSet.Text = "Set Master Passphrase";
                btnSet.Location = new Point(14, btnY);
                btnSet.Size = new Size(168, 34);
                btnSet.BackColor = Color.FromArgb(37, 99, 235);
                btnSet.ForeColor = Color.White;
                btnSet.FlatStyle = FlatStyle.Flat;
                btnSet.FlatAppearance.BorderSize = 0;
                btnSet.Font = new Font("Segoe UI Semibold", 9F);
                btnSet.Cursor = Cursors.Hand;
                btnSet.Click += (s, e) => OpenChangePrompt(false);
                this.Controls.Add(btnSet);

                Button btnReset = new Button();
                btnReset.UseMnemonic = false;
                btnReset.Text = "Reset App";
                btnReset.Location = new Point(190, btnY);
                btnReset.Size = new Size(106, 34);
                btnReset.BackColor = Color.FromArgb(185, 28, 28);
                btnReset.ForeColor = Color.White;
                btnReset.FlatStyle = FlatStyle.Flat;
                btnReset.FlatAppearance.BorderSize = 0;
                btnReset.Font = new Font("Segoe UI Semibold", 8.5F);
                btnReset.Cursor = Cursors.Hand;
                btnReset.Click += (s, e) => OpenResetConfirm();
                this.Controls.Add(btnReset);

                Button btnClose = new Button();
                btnClose.Text = "Close";
                btnClose.DialogResult = DialogResult.Cancel;
                btnClose.Location = new Point(440, btnY);
                btnClose.Size = new Size(90, 34);
                btnClose.BackColor = btnBg;
                btnClose.ForeColor = textPrimary;
                btnClose.FlatStyle = FlatStyle.Flat;
                btnClose.FlatAppearance.BorderColor = btnBorder;
                btnClose.Cursor = Cursors.Hand;
                this.Controls.Add(btnClose);

                this.AcceptButton = btnSet;
                this.CancelButton = btnClose;
            }
        }

        private void OpenChangePrompt(bool hasExisting)
        {
            using (ChangePassphrasePromptDialog prompt = new ChangePassphrasePromptDialog(_store, hasExisting, _darkMode))
            {
                if (prompt.ShowDialog(this) == DialogResult.OK)
                {
                    UpdatedSessionPassphrase = prompt.NewPassphrase;
                    MessageBox.Show(
                        this,
                        string.Format("Master Passphrase updated successfully.\r\nProfile credential vaults re-protected: {0}", prompt.RewrappedCount),
                        "Master Passphrase Saved",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                    this.DialogResult = DialogResult.OK;
                    this.Close();
                }
            }
        }

        private void OpenRemoveConfirm()
        {
            using (RemovePassphraseConfirmDialog confirm = new RemovePassphraseConfirmDialog(_store, _darkMode))
            {
                if (confirm.ShowDialog(this) == DialogResult.OK)
                {
                    UpdatedSessionPassphrase = "";
                    MessageBox.Show(
                        this,
                        string.Format("Master Passphrase removed.\r\n{0} credential profile(s) remain encrypted using Windows User Protection (CurrentUser).", confirm.MigratedCount),
                        "Passphrase Removed",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                    this.DialogResult = DialogResult.OK;
                    this.Close();
                }
            }
        }

        private void OpenResetConfirm()
        {
            using (ResetAppConfirmDialog confirm = new ResetAppConfirmDialog(_darkMode))
            {
                if (confirm.ShowDialog(this) == DialogResult.Yes)
                {
                    int removedProfiles = DomainProfileManager.ResetAllAppData(_store);
                    UpdatedSessionPassphrase = "";
                    AppWasReset = true;
                    MessageBox.Show(
                        this,
                        string.Format("Application reset complete.\r\nRemoved Master Passphrase lock, {0} saved domain profile(s), all protected credentials, and local preferences.", removedProfiles),
                        "Application Reset Complete",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information);
                    this.DialogResult = DialogResult.OK;
                    this.Close();
                }
            }
        }
    }

    // -------------------------------------------------------------
    // MULTI-DOMAIN PROFILES & ENCRYPTED CREDENTIAL SWITCHER DIALOG
    // -------------------------------------------------------------
    public class DomainCredentialsDialog : Form
    {
        private DomainProfileStore _store;
        private DomainProfile _selectedProfile;
        private string _sessionMasterPassphrase;
        private string _fallbackDomain;
        private string _fallbackUsername;
        private string _joinedDomain;
        private bool _darkMode;
        private bool _suppressSelectionEvents = false;
        private string _effectivePassword = "";
        private bool _loadedFromVault = false;
        private bool _useLocalIntegratedAuth = false;

        private ComboBox _cboProfiles;
        private Button _btnNewProfile;
        private Button _btnRenameProfile;
        private Button _btnDeleteProfile;

        private TextBox _txtDomain;
        private TextBox _txtUsername;
        private TextBox _txtPassword;
        private CheckBox _chkShowPassword;
        private CheckBox _chkSavePassword;

        private Panel _vaultBannerPanel;
        private Label _lblVaultStatus;
        private Button _btnPurgeVault;

        private Button _btnConnect;
        private Button _btnCancel;

        public DomainProfile SelectedProfile { get { return _selectedProfile; } }
        public string DomainName { get { return _txtDomain.Text; } }
        public string Username { get { return _txtUsername.Text; } }
        public string Password { get { return _effectivePassword; } }
        public bool UseLocalIntegratedAuth { get { return _useLocalIntegratedAuth; } }
        public bool LoadedFromVault { get { return _loadedFromVault; } }

        public DomainCredentialsDialog(
            DomainProfileStore store,
            DomainProfile activeProfile,
            string fallbackDomain,
            string fallbackUsername,
            string sessionMasterPassphrase,
            bool darkMode)
        {
            _store = store ?? new DomainProfileStore();
            _selectedProfile = activeProfile ?? DomainProfileManager.GetActiveProfile(_store);
            _fallbackDomain = fallbackDomain ?? "";
            _fallbackUsername = fallbackUsername ?? "";
            _joinedDomain = DomainProfileManager.GetJoinedComputerDomainSafe();
            _sessionMasterPassphrase = sessionMasterPassphrase ?? "";
            _darkMode = darkMode;

            this.Text = "Switch Domain & Multi-Profile Credentials";
            this.Size = new Size(640, 480);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color surface = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color inputBg = darkMode ? Color.FromArgb(15, 23, 42) : Color.White;
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            // 1. Top Profile Switcher & Management Panel
            Panel profilePanel = new Panel();
            profilePanel.Location = new Point(14, 14);
            profilePanel.Size = new Size(596, 86);
            profilePanel.BackColor = surface;
            profilePanel.BorderStyle = BorderStyle.FixedSingle;

            Label lblProf = new Label();
            lblProf.UseMnemonic = false;
            lblProf.Text = "Saved Domain Profiles (auto-selected on matching network):";
            lblProf.Font = new Font("Segoe UI Semibold", 9F);
            lblProf.ForeColor = textPrimary;
            lblProf.Location = new Point(12, 10);
            lblProf.AutoSize = true;
            profilePanel.Controls.Add(lblProf);

            _cboProfiles = new ComboBox();
            _cboProfiles.Location = new Point(14, 38);
            _cboProfiles.Size = new Size(364, 24);
            _cboProfiles.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboProfiles.BackColor = inputBg;
            _cboProfiles.ForeColor = textPrimary;
            _cboProfiles.SelectedIndexChanged += (s, e) => OnProfileComboChanged();
            profilePanel.Controls.Add(_cboProfiles);

            _btnNewProfile = new Button();
            _btnNewProfile.UseMnemonic = false;
            _btnNewProfile.Text = "+ New";
            _btnNewProfile.Location = new Point(386, 36);
            _btnNewProfile.Size = new Size(60, 28);
            _btnNewProfile.BackColor = btnBg;
            _btnNewProfile.ForeColor = textPrimary;
            _btnNewProfile.FlatStyle = FlatStyle.Flat;
            _btnNewProfile.FlatAppearance.BorderColor = btnBorder;
            _btnNewProfile.Font = new Font("Segoe UI Semibold", 8.5F);
            _btnNewProfile.Cursor = Cursors.Hand;
            _btnNewProfile.Click += (s, e) => CreateNewProfileClick();
            profilePanel.Controls.Add(_btnNewProfile);

            _btnRenameProfile = new Button();
            _btnRenameProfile.Text = "Rename";
            _btnRenameProfile.Location = new Point(452, 36);
            _btnRenameProfile.Size = new Size(66, 28);
            _btnRenameProfile.BackColor = btnBg;
            _btnRenameProfile.ForeColor = textPrimary;
            _btnRenameProfile.FlatStyle = FlatStyle.Flat;
            _btnRenameProfile.FlatAppearance.BorderColor = btnBorder;
            _btnRenameProfile.Font = new Font("Segoe UI Semibold", 8.5F);
            _btnRenameProfile.Cursor = Cursors.Hand;
            _btnRenameProfile.Click += (s, e) => RenameProfileClick();
            profilePanel.Controls.Add(_btnRenameProfile);

            _btnDeleteProfile = new Button();
            _btnDeleteProfile.Text = "Delete";
            _btnDeleteProfile.Location = new Point(524, 36);
            _btnDeleteProfile.Size = new Size(60, 28);
            _btnDeleteProfile.BackColor = btnBg;
            _btnDeleteProfile.ForeColor = Color.FromArgb(220, 38, 38);
            _btnDeleteProfile.FlatStyle = FlatStyle.Flat;
            _btnDeleteProfile.FlatAppearance.BorderColor = btnBorder;
            _btnDeleteProfile.Font = new Font("Segoe UI Semibold", 8.5F);
            _btnDeleteProfile.Cursor = Cursors.Hand;
            _btnDeleteProfile.Click += (s, e) => DeleteProfileClick();
            profilePanel.Controls.Add(_btnDeleteProfile);

            this.Controls.Add(profilePanel);

            // 2. Domain & Credentials Form Panel
            Panel contentPanel = new Panel();
            contentPanel.Location = new Point(14, 108);
            contentPanel.Size = new Size(596, 270);
            contentPanel.BackColor = surface;
            contentPanel.BorderStyle = BorderStyle.FixedSingle;

            Label lblHeader = new Label();
            lblHeader.UseMnemonic = false;
            lblHeader.Text = "Target Active Directory Domain & Authentication";
            lblHeader.Font = new Font("Segoe UI Semibold", 10F);
            lblHeader.ForeColor = textPrimary;
            lblHeader.Location = new Point(14, 12);
            lblHeader.AutoSize = true;
            contentPanel.Controls.Add(lblHeader);

            Label lblDom = new Label();
            lblDom.UseMnemonic = false;
            lblDom.Text = "Domain or DC (e.g. contoso.com or dc01.corp):";
            lblDom.Location = new Point(14, 42);
            lblDom.AutoSize = true;
            lblDom.ForeColor = textPrimary;
            contentPanel.Controls.Add(lblDom);

            _txtDomain = new TextBox();
            _txtDomain.Location = new Point(16, 62);
            _txtDomain.Size = new Size(562, 23);
            _txtDomain.BackColor = inputBg;
            _txtDomain.ForeColor = textPrimary;
            contentPanel.Controls.Add(_txtDomain);

            Label lblUser = new Label();
            lblUser.UseMnemonic = false;
            lblUser.Text = "Username (e.g. admin_user or contoso\\admin_user):";
            lblUser.Location = new Point(14, 94);
            lblUser.AutoSize = true;
            lblUser.ForeColor = textPrimary;
            contentPanel.Controls.Add(lblUser);

            _txtUsername = new TextBox();
            _txtUsername.Location = new Point(16, 114);
            _txtUsername.Size = new Size(272, 23);
            _txtUsername.BackColor = inputBg;
            _txtUsername.ForeColor = textPrimary;
            contentPanel.Controls.Add(_txtUsername);

            Label lblPass = new Label();
            lblPass.UseMnemonic = false;
            lblPass.Text = "Password (leave blank to use saved vault):";
            lblPass.Location = new Point(304, 94);
            lblPass.AutoSize = true;
            lblPass.ForeColor = textPrimary;
            contentPanel.Controls.Add(lblPass);

            _txtPassword = new TextBox();
            _txtPassword.Location = new Point(306, 114);
            _txtPassword.Size = new Size(272, 23);
            _txtPassword.UseSystemPasswordChar = true;
            _txtPassword.BackColor = inputBg;
            _txtPassword.ForeColor = textPrimary;
            contentPanel.Controls.Add(_txtPassword);

            _chkShowPassword = new CheckBox();
            _chkShowPassword.Text = "Show password";
            _chkShowPassword.Location = new Point(306, 142);
            _chkShowPassword.AutoSize = true;
            _chkShowPassword.ForeColor = textSecondary;
            _chkShowPassword.CheckedChanged += (s, e) => _txtPassword.UseSystemPasswordChar = !_chkShowPassword.Checked;
            contentPanel.Controls.Add(_chkShowPassword);

            _chkSavePassword = new CheckBox();
            _chkSavePassword.UseMnemonic = false;
            _chkSavePassword.Text = "Save & protect password for this profile (Windows User Protection)";
            _chkSavePassword.Location = new Point(16, 168);
            _chkSavePassword.AutoSize = true;
            _chkSavePassword.ForeColor = textPrimary;
            contentPanel.Controls.Add(_chkSavePassword);

            _vaultBannerPanel = new Panel();
            _vaultBannerPanel.Location = new Point(16, 200);
            _vaultBannerPanel.Size = new Size(562, 54);
            _vaultBannerPanel.BorderStyle = BorderStyle.FixedSingle;
            _vaultBannerPanel.BackColor = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(248, 250, 252);

            _lblVaultStatus = new Label();
            _lblVaultStatus.UseMnemonic = false;
            _lblVaultStatus.Location = new Point(10, 8);
            _lblVaultStatus.Size = new Size(424, 38);
            _lblVaultStatus.Font = new Font("Segoe UI", 8.25F);
            _lblVaultStatus.ForeColor = textSecondary;
            _vaultBannerPanel.Controls.Add(_lblVaultStatus);

            _btnPurgeVault = new Button();
            _btnPurgeVault.UseMnemonic = false;
            _btnPurgeVault.Text = "Purge Saved Creds";
            _btnPurgeVault.Location = new Point(440, 12);
            _btnPurgeVault.Size = new Size(112, 30);
            _btnPurgeVault.BackColor = btnBg;
            _btnPurgeVault.ForeColor = Color.FromArgb(220, 38, 38);
            _btnPurgeVault.FlatStyle = FlatStyle.Flat;
            _btnPurgeVault.FlatAppearance.BorderColor = btnBorder;
            _btnPurgeVault.Font = new Font("Segoe UI Semibold", 8F);
            _btnPurgeVault.Cursor = Cursors.Hand;
            _btnPurgeVault.Click += (s, e) => PurgeVaultClick();
            _vaultBannerPanel.Controls.Add(_btnPurgeVault);

            contentPanel.Controls.Add(_vaultBannerPanel);
            this.Controls.Add(contentPanel);

            // 3. Footer Action Buttons
            _btnConnect = new Button();
            _btnConnect.UseMnemonic = false;
            _btnConnect.Text = "Connect & Scan";
            _btnConnect.Location = new Point(352, 392);
            _btnConnect.Size = new Size(140, 36);
            _btnConnect.BackColor = Color.FromArgb(37, 99, 235);
            _btnConnect.ForeColor = Color.White;
            _btnConnect.FlatStyle = FlatStyle.Flat;
            _btnConnect.FlatAppearance.BorderSize = 0;
            _btnConnect.Font = new Font("Segoe UI Semibold", 9F);
            _btnConnect.Cursor = Cursors.Hand;
            _btnConnect.Click += (s, e) => BtnConnectClick();
            this.Controls.Add(_btnConnect);

            _btnCancel = new Button();
            _btnCancel.Text = "Cancel";
            _btnCancel.DialogResult = DialogResult.Cancel;
            _btnCancel.Location = new Point(500, 392);
            _btnCancel.Size = new Size(110, 36);
            _btnCancel.BackColor = btnBg;
            _btnCancel.ForeColor = textPrimary;
            _btnCancel.FlatStyle = FlatStyle.Flat;
            _btnCancel.FlatAppearance.BorderColor = btnBorder;
            _btnCancel.Font = new Font("Segoe UI Semibold", 9F);
            _btnCancel.Cursor = Cursors.Hand;
            this.Controls.Add(_btnCancel);

            this.AcceptButton = _btnConnect;
            this.CancelButton = _btnCancel;

            RefreshProfileCombo();
        }

        private void RefreshProfileCombo()
        {
            _suppressSelectionEvents = true;
            try
            {
                _cboProfiles.Items.Clear();
                foreach (DomainProfile dp in _store.Profiles)
                {
                    _cboProfiles.Items.Add(dp);
                }

                if (_selectedProfile != null)
                {
                    int idx = -1;
                    for (int i = 0; i < _cboProfiles.Items.Count; i++)
                    {
                        DomainProfile item = _cboProfiles.Items[i] as DomainProfile;
                        if (item != null && string.Equals(item.Id, _selectedProfile.Id, StringComparison.OrdinalIgnoreCase))
                        {
                            idx = i;
                            _selectedProfile = item;
                            break;
                        }
                    }
                    if (idx >= 0) _cboProfiles.SelectedIndex = idx;
                    else if (_cboProfiles.Items.Count > 0)
                    {
                        _cboProfiles.SelectedIndex = 0;
                        _selectedProfile = _cboProfiles.Items[0] as DomainProfile;
                    }
                    else
                    {
                        _selectedProfile = null;
                    }
                }
                else if (_cboProfiles.Items.Count > 0)
                {
                    _cboProfiles.SelectedIndex = 0;
                    _selectedProfile = _cboProfiles.Items[0] as DomainProfile;
                }
            }
            finally
            {
                _suppressSelectionEvents = false;
            }
            LoadSelectedProfileToForm();
        }

        private void OnProfileComboChanged()
        {
            if (_suppressSelectionEvents) return;
            _selectedProfile = _cboProfiles.SelectedItem as DomainProfile;
            if (_selectedProfile != null)
            {
                _store.ActiveProfileId = _selectedProfile.Id;
                DomainProfileManager.SaveProfiles(_store);
            }
            LoadSelectedProfileToForm();
        }

        private void LoadSelectedProfileToForm()
        {
            bool hasProf = (_selectedProfile != null);
            _btnRenameProfile.Enabled = hasProf;
            _btnDeleteProfile.Enabled = hasProf;

            _txtPassword.Text = "";
            if (_selectedProfile != null)
            {
                _txtDomain.Text = !string.IsNullOrEmpty(_selectedProfile.TargetDomain) ? _selectedProfile.TargetDomain : _fallbackDomain;
                _txtUsername.Text = _selectedProfile.AdminUsername ?? "";
            }
            else
            {
                _txtDomain.Text = _fallbackDomain;
                _txtUsername.Text = _fallbackUsername;
            }

            RefreshVaultBanner();
        }

        private void RefreshVaultBanner()
        {
            CredentialHealthMeta hm = DomainProfileManager.GetCredentialHealthMeta(_selectedProfile);
            MasterVaultMeta mv = DomainProfileManager.GetMasterVaultMeta();

            _chkSavePassword.Checked = hm.HasSavedCred || _selectedProfile == null;
            _btnPurgeVault.Enabled = hm.HasSavedCred || hm.CircuitBreakerTripped;

            if (hm.CircuitBreakerTripped)
            {
                _lblVaultStatus.ForeColor = Color.FromArgb(220, 38, 38);
                _lblVaultStatus.Text = "SAFETY GUARD CLEARED CREDENTIALS: " + hm.CircuitBreakerReason + "\r\nEnter a verified password and click Connect & Scan to update.";
            }
            else if (hm.HasSavedCred)
            {
                _lblVaultStatus.ForeColor = _darkMode ? Color.FromArgb(74, 222, 128) : Color.FromArgb(22, 163, 74);
                string mode = (hm.RequirePassphrase || mv.Enabled)
                    ? "Windows ProtectedData (CurrentUser) + Master Passphrase"
                    : "Windows ProtectedData (CurrentUser)";
                _lblVaultStatus.Text = string.Format("Encrypted vault saved ({0}).\r\nStatus: {1} - Leave password blank to connect using saved vault.", mode, hm.LastStatus);
            }
            else
            {
                _lblVaultStatus.ForeColor = _darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
                _lblVaultStatus.Text = "No saved password stored for this profile. When connected to your joined domain\r\n(" + (!string.IsNullOrEmpty(_joinedDomain) ? _joinedDomain : "local") + "), leaving user/password blank uses your local Windows creds.";
            }
        }

        private void CreateNewProfileClick()
        {
            string suggestion = (_txtDomain.Text ?? "").Trim();
            using (ProfileNamePromptDialog pd = new ProfileNamePromptDialog("New Domain Profile", "Enter a friendly name for the new domain profile:", suggestion, _darkMode))
            {
                if (pd.ShowDialog(this) == DialogResult.OK)
                {
                    DomainProfile created = DomainProfileManager.CreateProfile(
                        _store,
                        pd.ProfileName,
                        (_txtDomain.Text ?? "").Trim(),
                        (_txtUsername.Text ?? "").Trim(),
                        true);
                    _store.ActiveProfileId = created.Id;
                    DomainProfileManager.SaveProfiles(_store);
                    _selectedProfile = created;
                    RefreshProfileCombo();
                }
            }
        }

        private void RenameProfileClick()
        {
            if (_selectedProfile == null) return;
            using (ProfileNamePromptDialog pd = new ProfileNamePromptDialog("Rename Domain Profile", "Enter the new name for this profile:", _selectedProfile.Name, _darkMode))
            {
                if (pd.ShowDialog(this) == DialogResult.OK)
                {
                    _selectedProfile.Name = pd.ProfileName;
                    DomainProfileManager.SaveProfiles(_store);
                    RefreshProfileCombo();
                }
            }
        }

        private void DeleteProfileClick()
        {
            if (_selectedProfile == null) return;
            if (MessageBox.Show(this, string.Format("Delete profile '{0}' and securely wipe any saved encrypted credentials?", _selectedProfile.Name), "Confirm Delete Profile", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes)
            {
                DomainProfile target = _selectedProfile;
                _selectedProfile = null;
                DomainProfileManager.DeleteProfile(_store, target);
                _selectedProfile = DomainProfileManager.GetActiveProfile(_store);
                RefreshProfileCombo();
            }
        }

        private void PurgeVaultClick()
        {
            if (_selectedProfile == null) return;
            if (MessageBox.Show(this, string.Format("Securely overwrite and purge saved encrypted credentials for '{0}'?", _selectedProfile.Name), "Purge Saved Vault", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes)
            {
                DomainProfileManager.RemoveProfileCredentialVault(_selectedProfile, false, "NONE", "Manually purged by administrator.");
                _txtPassword.Clear();
                _chkSavePassword.Checked = false;
                RefreshVaultBanner();
            }
        }

        private void BtnConnectClick()
        {
            string domInput = (_txtDomain.Text ?? "").Trim();
            string userInput = (_txtUsername.Text ?? "").Trim();
            string typedPassword = _txtPassword.Text;

            if (!DomainProfileManager.IsValidRemoteTarget(domInput))
            {
                MessageBox.Show(this, "Please enter a valid target domain name or Domain Controller hostname.", "Domain Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            // If targeting the computer's joined domain with blank username & password and no saved vault, automatically use local Windows creds
            CredentialHealthMeta currentHm = DomainProfileManager.GetCredentialHealthMeta(_selectedProfile);
            bool matchesJoined = !string.IsNullOrEmpty(_joinedDomain) && DomainProfileManager.DomainsMatch(domInput, _joinedDomain);
            if (matchesJoined && string.IsNullOrEmpty(userInput) && string.IsNullOrEmpty(typedPassword) && !currentHm.HasSavedCred)
            {
                _useLocalIntegratedAuth = true;
                _effectivePassword = null;
                _loadedFromVault = false;
                this.DialogResult = DialogResult.OK;
                this.Close();
                return;
            }

            if (string.IsNullOrEmpty(userInput))
            {
                MessageBox.Show(this, "Please enter an Admin Username (or leave both username and password blank when connecting to your joined domain).", "Username Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            _useLocalIntegratedAuth = false;

            CredentialHealthMeta hm = DomainProfileManager.GetCredentialHealthMeta(_selectedProfile);
            bool willSaveVault = false;

            if (!string.IsNullOrEmpty(typedPassword))
            {
                _effectivePassword = typedPassword;
                willSaveVault = _chkSavePassword.Checked;
            }
            else if (hm.HasSavedCred)
            {
                if (!_chkSavePassword.Checked)
                {
                    DomainProfileManager.RemoveProfileCredentialVault(_selectedProfile, false, "NONE", "Cleared because 'Save password' was unchecked.");
                    MessageBox.Show(this, "Saved vault was cleared because 'Save & encrypt password' was unchecked. Please enter a password.", "Password Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    RefreshVaultBanner();
                    return;
                }

                UnwrappedCredentialResult unwrapped = DomainProfileManager.UnprotectProfileCredentialVault(_selectedProfile, _sessionMasterPassphrase);
                if (!unwrapped.Success)
                {
                    if (unwrapped.Corrupt)
                    {
                        DomainProfileManager.RemoveProfileCredentialVault(_selectedProfile, true, "CORRUPT", "Vault could not be decrypted: " + unwrapped.Error);
                        RefreshVaultBanner();
                    }
                    MessageBox.Show(this, "Could not load saved encrypted password: " + unwrapped.Error + "\r\nPlease enter your password manually.", "Vault Decrypt Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                if (!DomainProfileManager.DomainsMatch(unwrapped.TargetDomain, domInput))
                {
                    MessageBox.Show(this, "Target domain was changed. Please enter the password for the new domain before connecting.", "Password Required for Updated Domain", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                if (!string.Equals(unwrapped.Username ?? "", userInput, StringComparison.OrdinalIgnoreCase))
                {
                    MessageBox.Show(this, string.Format("Username was changed from '{0}' to '{1}'. Please enter the password for '{1}' before connecting.", unwrapped.Username, userInput), "Password Required for Updated Username", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                _effectivePassword = unwrapped.Password;
                _loadedFromVault = true;
            }
            else
            {
                MessageBox.Show(this, "Please enter a password for '" + userInput + "'.", "Password Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (_selectedProfile == null)
            {
                _selectedProfile = DomainProfileManager.CreateProfile(_store, domInput, domInput, userInput, true);
            }
            else
            {
                _selectedProfile.TargetDomain = domInput;
                _selectedProfile.TargetServer = domInput;
                _selectedProfile.AdminUsername = userInput;
                _selectedProfile.UseExplicitCreds = true;
            }

            _selectedProfile.LastUsedUtc = DateTime.UtcNow.ToString("o");
            _store.ActiveProfileId = _selectedProfile.Id;
            DomainProfileManager.SaveProfiles(_store);

            if (!string.IsNullOrEmpty(typedPassword))
            {
                if (willSaveVault)
                {
                    try
                    {
                        DomainProfileManager.SaveProfileCredentialVault(_selectedProfile, domInput, domInput, userInput, typedPassword, _sessionMasterPassphrase);
                        _loadedFromVault = true;
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show(this, "Could not encrypt/save credential vault: " + ex.Message, "Vault Encryption Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        _loadedFromVault = false;
                    }
                }
                else
                {
                    if (hm.HasSavedCred)
                    {
                        DomainProfileManager.RemoveProfileCredentialVault(_selectedProfile, false, "NONE", "Cleared because 'Save password' was unchecked.");
                    }
                    _loadedFromVault = false;
                }
            }

            this.DialogResult = DialogResult.OK;
            this.Close();
        }
    }

    // -------------------------------------------------------------
    // CHANGELOG & RELEASE NOTES POPUP DIALOG
    // -------------------------------------------------------------
    public class ChangelogDialog : Form
    {
        public ChangelogDialog(string newVersion, string changelogText, bool darkMode)
        {
            this.Text = string.Format("Account Lockout Helper - What's New in v{0}", newVersion);
            this.Size = new Size(640, 520);
            this.MinimumSize = new Size(500, 360);
            this.StartPosition = FormStartPosition.CenterParent;
            this.FormBorderStyle = FormBorderStyle.Sizable;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color surface = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color inputBg = darkMode ? Color.FromArgb(15, 23, 42) : Color.White;

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.Dock = DockStyle.Fill;
            layout.ColumnCount = 1;
            layout.RowCount = 3;
            layout.Padding = new Padding(16);
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 60F));  // Header
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F)); // Changelog RichText
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 50F));  // Footer with OK button
            this.Controls.Add(layout);

            // 1. Header Banner
            Panel headerPanel = new Panel();
            headerPanel.Dock = DockStyle.Fill;
            headerPanel.BackColor = surface;
            headerPanel.BorderStyle = BorderStyle.FixedSingle;

            Label lblTitle = new Label();
            lblTitle.Text = string.Format("Version {0} is Available!", newVersion);
            lblTitle.Font = new Font("Segoe UI", 11.5F, FontStyle.Bold);
            lblTitle.ForeColor = textPrimary;
            lblTitle.Location = new Point(14, 8);
            lblTitle.AutoSize = true;
            headerPanel.Controls.Add(lblTitle);

            Label lblSub = new Label();
            lblSub.Text = "Please review the changelog and release notes below before updating:";
            lblSub.Font = new Font("Segoe UI", 9F);
            lblSub.ForeColor = textSecondary;
            lblSub.Location = new Point(15, 33);
            lblSub.AutoSize = true;
            headerPanel.Controls.Add(lblSub);

            layout.Controls.Add(headerPanel, 0, 0);

            // 2. Scrollable Changelog RichTextBox
            RichTextBox rtbChangelog = new RichTextBox();
            rtbChangelog.Dock = DockStyle.Fill;
            rtbChangelog.BackColor = inputBg;
            rtbChangelog.ForeColor = textPrimary;
            rtbChangelog.Font = new Font("Segoe UI", 9.5F);
            rtbChangelog.ReadOnly = true;
            rtbChangelog.BorderStyle = BorderStyle.FixedSingle;
            rtbChangelog.ScrollBars = RichTextBoxScrollBars.Vertical;
            rtbChangelog.Text = string.IsNullOrEmpty(changelogText)
                ? string.Format("No detailed changelog provided for version {0}.", newVersion)
                : changelogText.Replace("\r\n", "\n").Replace("\n", "\r\n");
            layout.Controls.Add(rtbChangelog, 0, 1);

            // 3. Footer with OK button
            Panel footerPanel = new Panel();
            footerPanel.Dock = DockStyle.Fill;

            Button btnOk = new Button();
            btnOk.Text = "OK";
            btnOk.DialogResult = DialogResult.OK;
            btnOk.Size = new Size(110, 34);
            btnOk.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;
            btnOk.Location = new Point(footerPanel.Width - 110, 8);
            btnOk.BackColor = Color.FromArgb(37, 99, 235);
            btnOk.ForeColor = Color.White;
            btnOk.FlatStyle = FlatStyle.Flat;
            btnOk.FlatAppearance.BorderSize = 0;
            btnOk.Font = new Font("Segoe UI Semibold", 9F);
            btnOk.Cursor = Cursors.Hand;
            footerPanel.Controls.Add(btnOk);

            layout.Controls.Add(footerPanel, 0, 2);

            this.AcceptButton = btnOk;
            this.CancelButton = btnOk;
        }
    }

    // -------------------------------------------------------------
    // GITHUB APPLICATION UPDATER & SELF-REPLACEMENT DIALOG
    // -------------------------------------------------------------
    public class UpdateDialog : Form
    {
        private TextBox _txtRepo;
        private RichTextBox _rtbLog;
        private ProgressBar _progressBar;
        private Button _btnCheck;
        private Button _btnUpdate;
        private Button _btnViewChangelog;
        private Button _btnClose;
        private string _currentVersion;
        private string _remoteVersion = null;
        private string _downloadUrl = null;
        private string _latestChangelog = null;
        private bool _isDownloading = false;
        private bool _darkMode;
        private Action<GitHubReleaseCheckResult> _onCheckCompleted;

        public string Repository { get { return _txtRepo.Text.Trim(); } }

        public UpdateDialog(string currentVersion, string initialRepo, bool darkMode)
            : this(currentVersion, initialRepo, darkMode, null)
        {
        }

        public UpdateDialog(string currentVersion, string initialRepo, bool darkMode, Action<GitHubReleaseCheckResult> onCheckCompleted)
        {
            _currentVersion = currentVersion;
            _darkMode = darkMode;
            _onCheckCompleted = onCheckCompleted;

            this.Text = "Account Lockout Helper - Check for Updates";
            this.Size = new Size(620, 480);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : Color.FromArgb(243, 246, 250);
            Color surface = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color textPrimary = darkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
            Color textSecondary = darkMode ? Color.FromArgb(148, 163, 184) : Color.FromArgb(100, 116, 139);
            Color inputBg = darkMode ? Color.FromArgb(15, 23, 42) : Color.White;
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
            Color btnBorder = darkMode ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);

            this.BackColor = bg;
            this.ForeColor = textPrimary;

            Panel topPanel = new Panel();
            topPanel.Location = new Point(16, 14);
            topPanel.Size = new Size(572, 115);
            topPanel.BackColor = surface;
            topPanel.BorderStyle = BorderStyle.FixedSingle;

            Label lblTitle = new Label();
            lblTitle.Text = string.Format("Application Version: v{0} (Installed)", currentVersion);
            lblTitle.Font = new Font("Segoe UI Semibold", 10.5F);
            lblTitle.ForeColor = textPrimary;
            lblTitle.Location = new Point(14, 10);
            lblTitle.AutoSize = true;
            topPanel.Controls.Add(lblTitle);

            Label lblSub = new Label();
            lblSub.Text = "Checks GitHub for newer releases. When an update is confirmed, it downloads\r\nthe new executable, hot-swaps the current binary, and restarts automatically.";
            lblSub.Font = new Font("Segoe UI", 8.5F);
            lblSub.ForeColor = textSecondary;
            lblSub.Location = new Point(15, 33);
            lblSub.AutoSize = true;
            topPanel.Controls.Add(lblSub);

            Label lblRepo = new Label();
            lblRepo.Text = "GitHub Repository (owner/repo):";
            lblRepo.Font = new Font("Segoe UI Semibold", 8.5F);
            lblRepo.ForeColor = textPrimary;
            lblRepo.Location = new Point(15, 76);
            lblRepo.AutoSize = true;
            topPanel.Controls.Add(lblRepo);

            _txtRepo = new TextBox();
            _txtRepo.Text = string.IsNullOrEmpty(initialRepo) ? "mkstewart88/AD-AccountLockoutHelper" : initialRepo;
            _txtRepo.Location = new Point(205, 73);
            _txtRepo.Size = new Size(235, 23);
            _txtRepo.BackColor = inputBg;
            _txtRepo.ForeColor = textPrimary;
            topPanel.Controls.Add(_txtRepo);

            _btnCheck = new Button();
            _btnCheck.Text = "Check for Updates";
            _btnCheck.Location = new Point(445, 71);
            _btnCheck.Size = new Size(118, 27);
            _btnCheck.BackColor = btnBg;
            _btnCheck.ForeColor = textPrimary;
            _btnCheck.FlatStyle = FlatStyle.Flat;
            _btnCheck.FlatAppearance.BorderColor = btnBorder;
            _btnCheck.Font = new Font("Segoe UI Semibold", 8.5F);
            _btnCheck.Cursor = Cursors.Hand;
            _btnCheck.Click += (s, e) => RunUpdateCheckAsync();
            topPanel.Controls.Add(_btnCheck);

            this.Controls.Add(topPanel);

            _rtbLog = new RichTextBox();
            _rtbLog.Location = new Point(16, 138);
            _rtbLog.Size = new Size(572, 215);
            _rtbLog.BackColor = darkMode ? Color.FromArgb(10, 15, 30) : Color.FromArgb(248, 250, 252);
            _rtbLog.ForeColor = darkMode ? Color.FromArgb(226, 232, 240) : Color.FromArgb(30, 41, 59);
            _rtbLog.Font = new Font("Consolas", 9F);
            _rtbLog.ReadOnly = true;
            _rtbLog.BorderStyle = BorderStyle.FixedSingle;
            this.Controls.Add(_rtbLog);

            _progressBar = new ProgressBar();
            _progressBar.Location = new Point(16, 362);
            _progressBar.Size = new Size(572, 16);
            _progressBar.Style = ProgressBarStyle.Blocks;
            this.Controls.Add(_progressBar);

            _btnViewChangelog = new Button();
            _btnViewChangelog.Text = "View Changelog";
            _btnViewChangelog.Location = new Point(16, 390);
            _btnViewChangelog.Size = new Size(135, 34);
            _btnViewChangelog.BackColor = btnBg;
            _btnViewChangelog.ForeColor = textPrimary;
            _btnViewChangelog.FlatStyle = FlatStyle.Flat;
            _btnViewChangelog.FlatAppearance.BorderColor = btnBorder;
            _btnViewChangelog.Font = new Font("Segoe UI Semibold", 9F);
            _btnViewChangelog.Cursor = Cursors.Hand;
            _btnViewChangelog.Visible = false;
            _btnViewChangelog.Click += (s, e) => ShowChangelogPopup();
            this.Controls.Add(_btnViewChangelog);

            _btnUpdate = new Button();
            _btnUpdate.UseMnemonic = false;
            _btnUpdate.Text = "Update & Restart";
            _btnUpdate.Location = new Point(310, 390);
            _btnUpdate.Size = new Size(160, 34);
            _btnUpdate.BackColor = Color.FromArgb(37, 99, 235);
            _btnUpdate.ForeColor = Color.White;
            _btnUpdate.FlatStyle = FlatStyle.Flat;
            _btnUpdate.FlatAppearance.BorderSize = 0;
            _btnUpdate.Font = new Font("Segoe UI Semibold", 9F);
            _btnUpdate.Cursor = Cursors.Hand;
            _btnUpdate.Enabled = false;
            _btnUpdate.Click += (s, e) =>
            {
                DialogResult confirm = MessageBox.Show(
                    this,
                    string.Format("Download, replace this executable, and restart?\r\n\r\nSource Repository: {0}", _txtRepo.Text.Trim()),
                    "Confirm Application Update",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2);
                if (confirm == DialogResult.Yes) StartDownloadAndSelfUpdate();
            };
            this.Controls.Add(_btnUpdate);

            _btnClose = new Button();
            _btnClose.Text = "Close";
            _btnClose.DialogResult = DialogResult.OK;
            _btnClose.Location = new Point(480, 390);
            _btnClose.Size = new Size(108, 34);
            _btnClose.BackColor = btnBg;
            _btnClose.ForeColor = textPrimary;
            _btnClose.FlatStyle = FlatStyle.Flat;
            _btnClose.FlatAppearance.BorderColor = btnBorder;
            _btnClose.Font = new Font("Segoe UI Semibold", 9F);
            _btnClose.Cursor = Cursors.Hand;
            this.Controls.Add(_btnClose);

            this.AcceptButton = _btnUpdate;
            this.CancelButton = _btnClose;

            this.Shown += (s, e) => RunUpdateCheckAsync();
        }

        private void AppendLog(string message, Color? color = null)
        {
            if (this.InvokeRequired)
            {
                this.BeginInvoke((Action)(() => AppendLog(message, color)));
                return;
            }

            Color prev = _rtbLog.SelectionColor;
            if (color.HasValue) _rtbLog.SelectionColor = color.Value;
            _rtbLog.AppendText(message + "\r\n");
            _rtbLog.SelectionColor = prev;
            _rtbLog.ScrollToCaret();
        }

        private void ShowChangelogPopup()
        {
            try
            {
                string ver = _remoteVersion ?? _currentVersion;
                string notes = _latestChangelog;
                if (string.IsNullOrEmpty(notes))
                {
                    notes = string.Format(
                        "Account Lockout Helper - Multi-Domain Edition v{0}\r\n\r\n" +
                        "- Multi-Domain Profile Switcher with ProtectedData (DPAPI) vaults & 1-strike safety guard\r\n" +
                        "- Global Master Passphrase launch lock & PBKDF2-SHA1 (Rfc2898DeriveBytes) key derivation\r\n" +
                        "- Non-domain-joined remote execution via authenticated SMB IPC$ session (WNetAddConnection2W) & Event Log queries\r\n" +
                        "- Fast 7-day default lookback window with instant account filter & bounded multi-DC forensics\r\n" +
                        "- Live GitHub version badge, Octocat link & in-app self-update engine\r\n",
                        ver);
                }

                using (ChangelogDialog dlg = new ChangelogDialog(ver, notes, _darkMode))
                {
                    dlg.ShowDialog(this);
                }
            }
            catch { }
        }

        private void RunUpdateCheckAsync()
        {
            if (_isDownloading) return;

            _btnCheck.Enabled = false;
            _btnUpdate.Enabled = false;
            _progressBar.Style = ProgressBarStyle.Marquee;
            _rtbLog.Clear();
            AppendLog("[CHECK] Initializing GitHub connection with TLS 1.2 / TLS 1.3...");

            string repo = _txtRepo.Text.Trim();
            if (string.IsNullOrEmpty(repo))
            {
                repo = "mkstewart88/AD-AccountLockoutHelper";
                _txtRepo.Text = repo;
            }

            ThreadPool.QueueUserWorkItem(state =>
            {
                GitHubReleaseCheckResult checkRes = DomainProfileManager.QueryGitHubLatestRelease(repo, _currentVersion, true);
                if (this.IsDisposed) return;

                try
                {
                    this.BeginInvoke((Action)(() =>
                    {
                        if (this.IsDisposed) return;
                        _progressBar.Style = ProgressBarStyle.Blocks;
                        _progressBar.Value = 0;
                        _btnCheck.Enabled = true;

                        if (_onCheckCompleted != null)
                        {
                            try { _onCheckCompleted(checkRes); } catch { }
                        }

                        if (checkRes != null && checkRes.Success && !string.IsNullOrEmpty(checkRes.LatestVersion))
                        {
                            _remoteVersion = checkRes.LatestVersion;
                            _downloadUrl = checkRes.ExeDownloadUrl;
                            _latestChangelog = checkRes.ChangelogText;
                            _txtRepo.Text = checkRes.Repository;
                            _btnViewChangelog.Visible = true;

                            AppendLog(string.Format("[REPOSITORY] Target: https://github.com/{0}", checkRes.Repository));
                            AppendLog(string.Format("[STATUS] Installed Version: v{0}", _currentVersion));
                            AppendLog(string.Format("[STATUS] GitHub Latest Version: v{0}", checkRes.LatestVersion));

                            if (!string.IsNullOrEmpty(checkRes.ReleaseName))
                            {
                                AppendLog(string.Format("[RELEASE] {0}", checkRes.ReleaseName), Color.FromArgb(37, 99, 235));
                            }

                            if (checkRes.IsNewer)
                            {
                                AppendLog(string.Format("\r\n>>> NEW VERSION AVAILABLE (v{0})! <<<", checkRes.LatestVersion), Color.FromArgb(22, 163, 74));
                                AppendLog("Click 'Update & Restart' below to pull the latest version and restart the application, or click 'View Changelog' to review changes.");
                                _btnUpdate.UseMnemonic = false;
                                _btnUpdate.Text = "Update & Restart";
                                _btnUpdate.Enabled = true;

                                ShowChangelogPopup();
                            }
                            else
                            {
                                AppendLog("\r\n[UP TO DATE] You are running the latest version of Account Lockout Helper.", Color.FromArgb(22, 163, 74));
                                AppendLog("Click 'View Changelog' to review changes.");
                                _btnUpdate.UseMnemonic = false;
                                _btnUpdate.Text = "Update & Restart";
                                _btnUpdate.Enabled = false;
                            }
                        }
                        else
                        {
                            string err = (checkRes != null && !string.IsNullOrEmpty(checkRes.Error))
                                ? checkRes.Error
                                : "No release found on GitHub. Check repository name and connection.";
                            AppendLog("[ERROR] " + err, Color.FromArgb(220, 38, 38));
                        }
                    }));
                }
                catch { }
            });
        }

        private void StartDownloadAndSelfUpdate()
        {
            if (_isDownloading) return;
            _isDownloading = true;
            _btnCheck.Enabled = false;
            _btnUpdate.Enabled = false;
            _btnClose.Enabled = false;
            _progressBar.Style = ProgressBarStyle.Marquee;

            string repo = _txtRepo.Text.Trim();
            string exeDownloadUrl = _downloadUrl;

            AppendLog("\r\n========================================================");
            AppendLog("[UPDATE] Starting update process...");

            ThreadPool.QueueUserWorkItem(state =>
            {
                string stagingDir = Path.Combine(DomainProfileManager.AppDataRoot, "Updates");
                if (!Directory.Exists(stagingDir)) Directory.CreateDirectory(stagingDir);
                string newExePath = Path.Combine(stagingDir, "AccountLockoutHelper-MultiDomain_new.exe");
                string error = null;

                try
                {
                    try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)(3072 | 12288); }
                catch
                {
                    ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;
                }

                    if (!DomainProfileManager.IsValidGitHubRepoSlug(repo))
                    {
                        throw new Exception("Invalid GitHub repository slug. Expected format: owner/repo.");
                    }

                    bool downloadSuccess = false;

                    if (!string.IsNullOrEmpty(exeDownloadUrl))
                    {
                        if (!DomainProfileManager.IsAllowedGitHubUrl(exeDownloadUrl))
                        {
                            throw new Exception("Blocked release asset download URL outside official GitHub domains.");
                        }

                        AppendLog("[DOWNLOAD] Downloading Multi-Domain executable asset from GitHub...");
                        using (WebClient wc = new WebClient())
                        {
                            wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater");
                            wc.DownloadFile(exeDownloadUrl, newExePath);
                            if (File.Exists(newExePath) && new FileInfo(newExePath).Length > 10000)
                            {
                                byte[] header = new byte[2];
                                using (FileStream fs = File.OpenRead(newExePath))
                                {
                                    int readBytes = fs.Read(header, 0, 2);
                                    if (readBytes == 2 && header[0] == 0x4D && header[1] == 0x5A)
                                    {
                                        downloadSuccess = true;
                                        AppendLog("[DOWNLOAD] Binary download & PE header check complete (" + new FileInfo(newExePath).Length + " bytes).");
                                    }
                                    else
                                    {
                                        try { File.Delete(newExePath); } catch { }
                                        throw new Exception("Downloaded release executable failed PE header validation.");
                                    }
                                }
                            }
                        }
                    }

                    if (!downloadSuccess)
                    {
                        AppendLog("[PULL] Pulling Multi-Domain source code (Program-Code-MultiDomain.cs) from GitHub...");
                        string rawCsUrl = string.Format("https://raw.githubusercontent.com/{0}/main/Program-Code-MultiDomain.cs", repo);
                        string tempCsPath = Path.Combine(stagingDir, "Program-Code-MultiDomain_new.cs");

                        using (WebClient wc = new WebClient())
                        {
                            wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater");
                            try
                            {
                                wc.DownloadFile(rawCsUrl, tempCsPath);
                            }
                            catch
                            {
                                string rawCsMaster = string.Format("https://raw.githubusercontent.com/{0}/master/Program-Code-MultiDomain.cs", repo);
                                wc.DownloadFile(rawCsMaster, tempCsPath);
                            }
                        }

                        if (!File.Exists(tempCsPath) || new FileInfo(tempCsPath).Length < 5000)
                        {
                            throw new Exception("Downloaded Program-Code-MultiDomain.cs file is missing or corrupt.");
                        }

                        string sourceCheck = File.ReadAllText(tempCsPath);
                        if (!sourceCheck.Contains("namespace DomainLockoutHelper") || !sourceCheck.Contains("APP_VERSION"))
                        {
                            try { File.Delete(tempCsPath); } catch { }
                            throw new Exception("Downloaded Program-Code-MultiDomain.cs failed structural integrity check.");
                        }

                        AppendLog("[COMPILE] Compiling updated code natively using Microsoft C# compiler (csc.exe)...");

                        string sysRoot = Environment.GetEnvironmentVariable("SystemRoot");
                        if (string.IsNullOrEmpty(sysRoot)) sysRoot = "C:\\Windows";
                        string cscPath = Path.Combine(sysRoot, @"Microsoft.NET\Framework64\v4.0.30319\csc.exe");
                        if (!File.Exists(cscPath))
                        {
                            cscPath = Path.Combine(sysRoot, @"Microsoft.NET\Framework\v4.0.30319\csc.exe");
                        }

                        if (!File.Exists(cscPath))
                        {
                            throw new Exception("Could not locate csc.exe compiler in Microsoft.NET Framework v4.0.30319.");
                        }

                        string cscArgs = string.Format(
                            "/target:winexe /platform:anycpu /optimize+ /out:\"{0}\" \"{1}\" /reference:System.dll,System.Core.dll,System.DirectoryServices.dll,System.DirectoryServices.AccountManagement.dll,System.Windows.Forms.dll,System.Drawing.dll,System.Security.dll",
                            newExePath,
                            tempCsPath);

                        ProcessStartInfo cscPsi = new ProcessStartInfo(cscPath, cscArgs);
                        cscPsi.CreateNoWindow = true;
                        cscPsi.UseShellExecute = false;
                        cscPsi.RedirectStandardOutput = true;
                        cscPsi.RedirectStandardError = true;

                        using (Process cscProc = Process.Start(cscPsi))
                        {
                            StringBuilder outSb = new StringBuilder();
                            StringBuilder errSb = new StringBuilder();
                            cscProc.OutputDataReceived += (s, ea) => { if (ea.Data != null) outSb.AppendLine(ea.Data); };
                            cscProc.ErrorDataReceived += (s, ea) => { if (ea.Data != null) errSb.AppendLine(ea.Data); };
                            cscProc.BeginOutputReadLine();
                            cscProc.BeginErrorReadLine();
                            cscProc.WaitForExit();

                            if (cscProc.ExitCode != 0 || !File.Exists(newExePath))
                            {
                                throw new Exception("Compilation failed (Exit " + cscProc.ExitCode + "):\r\n" + outSb.ToString() + "\r\n" + errSb.ToString());
                            }
                        }

                        AppendLog("[COMPILE] Compilation succeeded: New AccountLockoutHelper-MultiDomain.exe generated.");
                        try { File.Delete(tempCsPath); } catch { }
                    }

                    string currentExePath = Application.ExecutablePath;
                    string backupExePath = Path.Combine(stagingDir, "AccountLockoutHelper-MultiDomain_prev.exe");
                    AppendLog("[SWAP] Updating executable cleanly in place...");

                    try { if (File.Exists(backupExePath)) File.Delete(backupExePath); } catch { }
                    File.Move(currentExePath, backupExePath);
                    try
                    {
                        File.Copy(newExePath, currentExePath, true);
                    }
                    catch
                    {
                        try { if (!File.Exists(currentExePath) && File.Exists(backupExePath)) File.Move(backupExePath, currentExePath); } catch { }
                        throw;
                    }
                    try { File.Delete(newExePath); } catch { }

                    AppendLog("[RESTART] Launching updated AccountLockoutHelper-MultiDomain.exe...", Color.FromArgb(22, 163, 74));
                    Process.Start(new ProcessStartInfo(currentExePath));

                    Thread.Sleep(350);

                    this.BeginInvoke((Action)(() =>
                    {
                        Application.Exit();
                        Environment.Exit(0);
                    }));
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    this.BeginInvoke((Action)(() =>
                    {
                        _isDownloading = false;
                        _btnCheck.Enabled = true;
                        _btnUpdate.Enabled = true;
                        _btnClose.Enabled = true;
                        _progressBar.Style = ProgressBarStyle.Blocks;
                        AppendLog("[FAILED] Update error: " + error, Color.FromArgb(220, 38, 38));
                    }));
                }
            });
        }
    }
}
