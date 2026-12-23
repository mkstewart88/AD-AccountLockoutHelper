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
//    System.DirectoryServices.AccountManagement.dll,System.Windows.Forms.dll,System.Drawing.dll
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
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Account Lockout Helper (Domain-Joined Edition)")]
[assembly: AssemblyDescription("Active Directory Account Lockout Diagnostic Tool (Domain-Joined Zero-EDR Edition)")]
[assembly: AssemblyConfiguration("")]
[assembly: AssemblyCompany("Account Lockout Helper Contributors")]
[assembly: AssemblyProduct("Account Lockout Helper")]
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
        public bool IsTargetUser { get; set; }
    }

    // -----------------------------------------------------------------
    // SHARED DOMAIN-JOIN HELPER, VALIDATORS & GITHUB RELEASE CHECKER
    // Zero credential storage, zero DPAPI/crypto, zero network NIC scans.
    // -----------------------------------------------------------------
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

    public static class AppDomainHelper
    {
        public static string AppDataRoot
        {
            get
            {
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                return Path.Combine(local, "AccountLockoutHelper");
            }
        }

        public static string GetJoinedComputerDomainSafe()
        {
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
                if (c == '\'' || c == '"' || c == '[' || c == ']' || c < ' ') continue;
                sb.Append(c);
            }
            return sb.ToString();
        }

        public static bool IsValidRemoteTarget(string target)
        {
            if (string.IsNullOrEmpty(target)) return false;
            string t = target.Trim();
            if (t.Length == 0 || t.Length > 255) return false;
            if (t.StartsWith("-") || t.StartsWith("/")) return false;
            return Regex.IsMatch(t, @"^[a-zA-Z0-9.\-_]+$");
        }

        public static bool IsValidSessionId(string sessionId)
        {
            if (string.IsNullOrEmpty(sessionId)) return false;
            return Regex.IsMatch(sessionId.Trim(), @"^\d+$");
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
                try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls; } catch { }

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

                    try
                    {
                        string apiUrl = string.Format("https://api.github.com/repos/{0}/releases?per_page=1", testRepo);
                        using (WebClient wc = new WebClient())
                        {
                            wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater");
                            wc.Headers.Add("Accept", "application/vnd.github+json");
                            wc.Headers.Add("Cache-Control", "no-cache");
                            string json = wc.DownloadString(apiUrl);
                            Match tagMatch = Regex.Match(json, "\"tag_name\"\\s*:\\s*\"([^\"]+)\"");
                            if (tagMatch.Success)
                            {
                                relVer = tagMatch.Groups[1].Value.TrimStart('v', 'V');
                                Match nameMatch = Regex.Match(json, "\"name\"\\s*:\\s*\"([^\"]+)\"");
                                if (nameMatch.Success) releaseName = nameMatch.Groups[1].Value;
                                Match bodyMatch = Regex.Match(json, "\"body\"\\s*:\\s*\"([^\"]*)\"");
                                if (bodyMatch.Success)
                                {
                                    try { releaseNotes = Regex.Unescape(bodyMatch.Groups[1].Value); }
                                    catch { releaseNotes = bodyMatch.Groups[1].Value; }
                                }
                                MatchCollection exeMatches = Regex.Matches(json, "\"browser_download_url\"\\s*:\\s*\"([^\"]+\\.exe)\"");
                                foreach (Match em in exeMatches)
                                {
                                    string candidateUrl = em.Groups[1].Value;
                                    if (candidateUrl.IndexOf("MultiDomain", StringComparison.OrdinalIgnoreCase) < 0)
                                    {
                                        foundUrl = candidateUrl;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    catch { }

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
                        foundUrl = null;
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
        private QUserSessionItem _selectedSession = null;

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
            InitializeComponent();
            if (_isDarkMode) ApplyTheme(true);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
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
            this.Text = string.Format("Account Lockout Helper - Domain-Joined Edition (v{0})", APP_VERSION);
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

            // Toolbar Order (Left -> Right): Version > GitHub Icon > Dark Mode > Refresh Forensics
            _btnUpdate = new Button();
            _btnUpdate.UseMnemonic = false;
            _btnUpdate.Text = "v" + APP_VERSION;
            _btnUpdate.AccessibleName = string.Format("Installed Version v{0} - Check for Updates", APP_VERSION);
            _btnUpdate.Size = new Size(130, 34);
            _btnUpdate.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnUpdate.Location = new Point(headerPanel.Width - 520, 16);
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
            _btnGitHub.Location = new Point(headerPanel.Width - 380, 16);
            _btnGitHub.BackColor = Color.FromArgb(241, 245, 249);
            _btnGitHub.ForeColor = Color.FromArgb(15, 23, 42);
            _btnGitHub.FlatStyle = FlatStyle.Flat;
            _btnGitHub.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnGitHub.Cursor = Cursors.Hand;
            _btnGitHub.Paint += (s, e) => PaintGitHubOctocat(s as Control, e);
            _btnGitHub.Click += (s, e) => OpenGitHubClick(s, e);
            _toolTip.SetToolTip(_btnGitHub, "Open GitHub repository in your default web browser.");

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

        // -------------------------------------------------------------
        // DARK MODE THEME TOGGLE & CONTROL STYLING
        // Reduces eye strain for admins working in server rooms & dark offices
        // -------------------------------------------------------------
        private void ToggleDarkMode()
        {
            _isDarkMode = !_isDarkMode;
            ApplyTheme(_isDarkMode);
            SaveSettings(_savedGitHubRepo);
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

            if (_statusStrip != null)
            {
                _statusStrip.BackColor = dark ? Color.FromArgb(15, 23, 42) : Color.FromArgb(232, 238, 246);
            }
            if (_statusLabel != null) _statusLabel.ForeColor = textSecondary;
            if (_countsLabel != null) _countsLabel.ForeColor = textPrimary;
            if (_domainInfoLabel != null) _domainInfoLabel.ForeColor = textSecondary;
            if (_authModeLabel != null)
            {
                _authModeLabel.ForeColor = dark ? Color.FromArgb(96, 165, 250) : Color.FromArgb(37, 99, 235);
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
        // SETTINGS PERSISTENCE (UI THEME & GITHUB REPOSITORY ONLY)
        // Zero credential storage: uses native Integrated Windows Auth.
        // -------------------------------------------------------------
        private void LoadSavedSettings()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\AccountLockoutHelper", false))
                {
                    if (key != null)
                    {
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

            try
            {
                string iniPath = Path.Combine(AppDomainHelper.AppDataRoot, "settings.ini");
                if (File.Exists(iniPath))
                {
                    string[] lines = File.ReadAllLines(iniPath);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        string line = lines[i];
                        if (line.StartsWith("LastGitHubRepo=", StringComparison.OrdinalIgnoreCase))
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

            // Auto-migrate legacy or invalid repository name to default GitHub repository
            if (string.IsNullOrEmpty(_savedGitHubRepo) ||
                _savedGitHubRepo.Equals("mkstewart88/Account-Lockout-Helper", StringComparison.OrdinalIgnoreCase) ||
                !AppDomainHelper.IsValidGitHubRepoSlug(_savedGitHubRepo))
            {
                _savedGitHubRepo = "mkstewart88/AD-AccountLockoutHelper";
            }
        }

        private void SaveSettings(string repo = null)
        {
            if (!string.IsNullOrEmpty(repo) && AppDomainHelper.IsValidGitHubRepoSlug(repo))
            {
                _savedGitHubRepo = repo.Trim();
            }

            try
            {
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(@"Software\AccountLockoutHelper"))
                {
                    if (key != null)
                    {
                        key.SetValue("LastGitHubRepo", _savedGitHubRepo ?? "mkstewart88/AD-AccountLockoutHelper", RegistryValueKind.String);
                        key.SetValue("DarkMode", _isDarkMode ? "1" : "0", RegistryValueKind.String);
                    }
                }
            }
            catch { }

            try
            {
                string folder = AppDomainHelper.AppDataRoot;
                if (!Directory.Exists(folder)) Directory.CreateDirectory(folder);
                string iniPath = Path.Combine(folder, "settings.ini");
                File.WriteAllText(
                    iniPath,
                    string.Format("LastGitHubRepo={0}\r\nDarkMode={1}\r\n",
                        _savedGitHubRepo,
                        _isDarkMode ? "1" : "0"));
            }
            catch { }
        }

        private DirectoryEntry CreateLdapRootEntry(string domainOverride = null)
        {
            string targetDom = !string.IsNullOrEmpty(domainOverride) && !domainOverride.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                ? domainOverride
                : _domainName;

            if (!string.IsNullOrEmpty(targetDom))
            {
                return new DirectoryEntry("LDAP://" + targetDom);
            }
            return new DirectoryEntry();
        }

        private DirectorySearcher CreateDirectorySearcher(string domainOverride = null)
        {
            return new DirectorySearcher(CreateLdapRootEntry(domainOverride));
        }

        private DirectoryEntry GetDirectoryEntryFromPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return new DirectoryEntry();
            return new DirectoryEntry(path);
        }

        private EventLogSession CreateEventLogSession(string targetServer)
        {
            return new EventLogSession(targetServer);
        }

        private PrincipalContext CreatePrincipalContext(string domainOverride = null)
        {
            string targetDom = !string.IsNullOrEmpty(domainOverride) && !domainOverride.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                ? domainOverride
                : _domainName;

            if (!string.IsNullOrEmpty(targetDom))
            {
                return new PrincipalContext(ContextType.Domain, targetDom);
            }
            return new PrincipalContext(ContextType.Domain);
        }

        private void UpdateAuthModeStatusLabel()
        {
            if (_authModeLabel == null || _authModeLabel.IsDisposed) return;

            string joined = AppDomainHelper.GetJoinedComputerDomainSafe();
            string domDisplay = !string.IsNullOrEmpty(_domainName) && !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                ? _domainName
                : joined;
            _authModeLabel.Text = !string.IsNullOrEmpty(domDisplay)
                ? string.Format("[{0} | Integrated Windows Auth]", domDisplay)
                : "[Integrated Windows Auth]";
            _authModeLabel.ForeColor = _isDarkMode ? Color.FromArgb(96, 165, 250) : Color.FromArgb(37, 99, 235);
        }

        private void OnFormShownStartup()
        {
            try
            {
                string stalePrevExe = Path.Combine(AppDomainHelper.AppDataRoot, @"Updates\AccountLockoutHelper_prev.exe");
                if (File.Exists(stalePrevExe)) File.Delete(stalePrevExe);
            }
            catch { }

            UpdateHeaderUpdateButtonState(false, "", null);
            UpdateAuthModeStatusLabel();

            System.Windows.Forms.Timer startupUpdateTimer = new System.Windows.Forms.Timer();
            startupUpdateTimer.Interval = 1800;
            startupUpdateTimer.Tick += (ts, te) =>
            {
                startupUpdateTimer.Stop();
                startupUpdateTimer.Dispose();
                if (!this.IsDisposed) StartStartupUpdateCheckAsync();
            };
            startupUpdateTimer.Start();

            StartJoinedDomainStartupAsync();
        }

        private void StartStartupUpdateCheckAsync()
        {
            ThreadPool.QueueUserWorkItem(state =>
            {
                GitHubReleaseCheckResult res = AppDomainHelper.QueryGitHubLatestRelease(_savedGitHubRepo, APP_VERSION, false);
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

        private void StartJoinedDomainStartupAsync()
        {
            _isStartupDetectBusy = true;
            UpdateProgressBarVisibility();
            _statusLabel.Text = "Verifying joined Active Directory domain using Integrated Windows Auth...";

            ThreadPool.QueueUserWorkItem(state =>
            {
                string joinedDomain = "";
                bool domainReachable = false;

                try
                {
                    joinedDomain = AppDomainHelper.GetJoinedComputerDomainSafe();
                    if (!string.IsNullOrEmpty(joinedDomain))
                    {
                        try
                        {
                            using (DirectoryEntry rootDse = new DirectoryEntry("LDAP://" + joinedDomain + "/RootDSE"))
                            {
                                object test = rootDse.NativeObject;
                                if (test != null) domainReachable = true;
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

                        if (domainReachable)
                        {
                            _statusLabel.Text = string.Format("Connected to joined domain '{0}' using Integrated Windows Auth.", joinedDomain);
                            UpdateAuthModeStatusLabel();
                            StartRefreshAsync();
                        }
                        else
                        {
                            UpdateAuthModeStatusLabel();
                            _domainInfoLabel.Text = string.IsNullOrEmpty(joinedDomain)
                                ? "Domain: Not domain-joined"
                                : string.Format("Domain: {0} (Unreachable)", joinedDomain);
                            _statusLabel.Text = string.IsNullOrEmpty(joinedDomain)
                                ? "Not domain-joined. This Zero-EDR edition requires a domain-joined PC (use Multi-Domain edition for workgroup PCs)."
                                : string.Format("Joined domain '{0}' could not be reached. Connect to domain/VPN and press F5.", joinedDomain);
                        }
                    }));
                }
                catch { }
            });
        }

        private void OpenGitHubClick(object sender, EventArgs e)
        {
            try
            {
                string target = string.IsNullOrEmpty(_savedGitHubRepo) ? "mkstewart88/AD-AccountLockoutHelper" : _savedGitHubRepo.Trim();
                string url;
                if (AppDomainHelper.IsValidGitHubRepoSlug(target))
                {
                    url = "https://github.com/" + target;
                }
                else if (AppDomainHelper.IsAllowedGitHubUrl(target))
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
                    SaveSettings(_savedGitHubRepo);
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

                try
                {
                    // 1. Discover Domain Controllers using Integrated Windows Auth on the joined domain
                    try
                    {
                        Domain currentDomain = Domain.GetCurrentDomain();
                        domainName = currentDomain.Name;
                        foreach (DomainController dc in currentDomain.DomainControllers)
                        {
                            dcs.Add(dc.Name);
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

                    if (dcs.Count == 0)
                    {
                        errorMsg = "No Active Directory Domain Controllers could be contacted using Integrated Windows Auth. Verify domain join, network, or VPN.";
                    }
                    else
                    {
                        // Pre-map discovered DC IPs so Notable Client IPs identify DCs even without DNS PTR zones
                        AppDomainHelper.RunBoundedParallel(dcs, 4, delegate(string dcHost)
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
                        try
                        {
                            using (DirectorySearcher searcher = CreateDirectorySearcher(domainName))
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
                                            try
                                            {
                                                using (DirectoryEntry de = GetDirectoryEntryFromPath(res.Path))
                                                {
                                                    isActivelyLocked = (bool)de.InvokeGet("IsAccountLocked");
                                                }
                                            }
                                            catch
                                            {
                                                try
                                                {
                                                    using (PrincipalContext pctx = CreatePrincipalContext(domainName))
                                                    {
                                                        using (UserPrincipal up = UserPrincipal.FindByIdentity(pctx, sam))
                                                        {
                                                            if (up != null) isActivelyLocked = up.IsAccountLockedOut();
                                                        }
                                                    }
                                                }
                                                catch { isActivelyLocked = false; }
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
                        }

                        // 3. Bounded parallel scan of Event 4740 / 4767 across Domain Controllers
                        Dictionary<string, List<LockoutEventItem>> eventMap = new Dictionary<string, List<LockoutEventItem>>(StringComparer.OrdinalIgnoreCase);
                        object eventMapLock = new object();
                        long windowMs = (long)windowDays * 86400000L;
                        int completedDcs = 0;
                        int totalDcs = dcs.Count;
                        string queryStr = string.Format("*[System[((EventID=4740 or EventID=4767)) and TimeCreated[timediff(@SystemTime) <= {0}]]]", windowMs);

                        AppDomainHelper.RunBoundedParallel(dcs, 4, delegate(string dc)
                        {
                            if (this.IsDisposed || scanSeq != _scanLoadSeq) return;
                            try
                            {
                                EventLogQuery elq = new EventLogQuery("Security", PathType.LogName, queryStr);
                                elq.Session = CreateEventLogSession(dc);

                                using (EventLogReader reader = new EventLogReader(elq))
                                {
                                    EventRecord record;
                                    int count = 0;
                                    while ((record = reader.ReadEvent()) != null && count < 800)
                                    {
                                        count++;
                                        int eventId = record.Id;
                                        string rawUser = null;
                                        string caller = null;
                                        string unlockedBy = null;

                                        if (eventId == 4767)
                                        {
                                            if (record.Properties.Count > 0 && record.Properties[0].Value != null)
                                                rawUser = record.Properties[0].Value.ToString();

                                            string subUser = (record.Properties.Count > 4 && record.Properties[4].Value != null) ? record.Properties[4].Value.ToString() : null;
                                            string subDomain = (record.Properties.Count > 5 && record.Properties[5].Value != null) ? record.Properties[5].Value.ToString() : null;
                                            if (!string.IsNullOrEmpty(subUser))
                                            {
                                                unlockedBy = !string.IsNullOrEmpty(subDomain) ? subDomain + "\\" + subUser : subUser;
                                            }
                                        }
                                        else
                                        {
                                            if (record.Properties.Count > 0 && record.Properties[0].Value != null)
                                                rawUser = record.Properties[0].Value.ToString();
                                            if (record.Properties.Count > 1 && record.Properties[1].Value != null)
                                                caller = record.Properties[1].Value.ToString();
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
                            catch (Exception ex)
                            {
                                Debug.WriteLine("DC Event log error on " + dc + ": " + ex.Message);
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
                        });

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
                                orFilter.Append(AppDomainHelper.EscapeLdapFilterValue(pendingSams[offset + k]));
                                orFilter.Append(")");
                            }
                            orFilter.Append("))");

                            try
                            {
                                using (DirectorySearcher searcher = CreateDirectorySearcher(domainName))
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

                        _discoveredDCs = dcs;
                        _domainName = domainName;

                        _domainInfoLabel.Text = string.Format("Domain: {0} ({1} DCs online)", domainName, dcs.Count);

                        if (errorMsg != null && dcs.Count == 0)
                        {
                            _statusLabel.Text = "Notice: " + errorMsg;
                            UpdateAuthModeStatusLabel();
                            MessageBox.Show(
                                this,
                                "Could not contact an Active Directory Domain Controller for the local computer.\r\n\r\n" +
                                "Account Lockout Helper (Domain-Joined Edition) uses native Integrated Windows Authentication on domain-joined machines.\r\n\r\n" +
                                "If this computer is not domain-joined or you need to authenticate to another domain with custom credentials, use AccountLockoutHelper-MultiDomain.exe.",
                                "Domain Connection Notice",
                                MessageBoxButtons.OK,
                                MessageBoxIcon.Information);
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
            List<LockoutEventItem> existingEventsSnapshot = new List<LockoutEventItem>(targetForForensics.Events);
            string latestCallerSnapshot = targetForForensics.LatestCaller;
            DateTime? latestTimeSnapshot = targetForForensics.LatestEventTime;

            _isAccountBusy = true;
            UpdateProgressBarVisibility();
            _statusLabel.Text = string.Format("Loading targeted forensics (4625, 4771, 4624) and caller computers / notable IPs for {0}...", targetForForensics.SamAccountName);

            ThreadPool.QueueUserWorkItem(state =>
            {
                List<LockoutEventItem> deepEvents = FetchTargetedForensicEventsList(targetForForensics);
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
                AppDomainHelper.RunBoundedParallel(ipList, 4, delegate(CallerComputerItem item)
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

        private List<LockoutEventItem> FetchTargetedForensicEventsList(UserRecord user)
        {
            List<LockoutEventItem> deepEvents = new List<LockoutEventItem>();
            if (user == null) return deepEvents;
            string safeSam = AppDomainHelper.SanitizeXPathValue(user.SamAccountName);
            if (string.IsNullOrEmpty(safeSam)) return deepEvents;

            List<string> dcs = _discoveredDCs;
            if (dcs == null || dcs.Count == 0) return deepEvents;

            string rawDom = !string.IsNullOrEmpty(_domainName) ? _domainName : Environment.GetEnvironmentVariable("USERDNSDOMAIN");
            string safeDom = AppDomainHelper.SanitizeXPathValue(rawDom);

            string userTargetFilter;
            if (!string.IsNullOrEmpty(safeDom) && !safeDom.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
            {
                userTargetFilter = string.Format("(*[EventData[Data[@Name='TargetUserName']='{0}']] or *[EventData[Data[@Name='TargetUserName']='{0}@{1}']] or *[EventData[Data[@Name='SamAccountName']='{0}']])", safeSam, safeDom);
            }
            else
            {
                userTargetFilter = string.Format("(*[EventData[Data[@Name='TargetUserName']='{0}']] or *[EventData[Data[@Name='SamAccountName']='{0}']])", safeSam);
            }

            string xpath = string.Format(
                "*[System[(((EventID=4625 or EventID=4771 or EventID=4740 or EventID=4776 or EventID=4767 or EventID=4724) and TimeCreated[timediff(@SystemTime) <= 604800000]) or (EventID=4624 and TimeCreated[timediff(@SystemTime) <= 86400000]))]] and {0}",
                userTargetFilter);

            object deepLock = new object();

            AppDomainHelper.RunBoundedParallel(dcs, 4, delegate(string dc)
            {
                List<LockoutEventItem> dcEvents = new List<LockoutEventItem>();
                try
                {
                    EventLogQuery query = new EventLogQuery("Security", PathType.LogName, xpath);
                    query.ReverseDirection = true;
                    query.Session = CreateEventLogSession(dc);

                    Stopwatch dcSw = Stopwatch.StartNew();
                    using (EventLogReader reader = new EventLogReader(query))
                    {
                        EventRecord record;
                        int count = 0;
                        while ((record = reader.ReadEvent()) != null && count < 35)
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
                                caller = GetNamedEventDataFromXml(xml, "Workstation");
                                subStatus = "Account Locked Out";
                            }
                            else if (id == 4776)
                            {
                                caller = GetNamedEventDataFromXml(xml, "Workstation");
                                subStatus = GetNamedEventDataFromXml(xml, "Status");
                                if (string.IsNullOrEmpty(subStatus)) subStatus = "0xC000006A (Bad Password)";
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
                if (m.Success) return m.Groups[1].Value.Trim();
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
                rootCause = "[CONFIRMED STALE CREDENTIALS] Password Changed Recently While Devices Held Old Credentials";
                remediation = string.Format(
                    "* WHAT OCCURRED:\r\n  The user changed their Active Directory password {0:F1} hours ago ({1:yyyy-MM-dd HH:mm:ss}). Caller device '{2}' recorded failed authentication attempts shortly after this change.\r\n  This confirms that stored credentials in Windows Credential Manager, a mapped network drive, an email client, or a background scheduled task are submitting outdated credentials.\r\n\r\n* REMEDIATION ACTION PLAN:\r\n  1. Log into or remote into '{2}'.\r\n  2. Open Start Menu -> Control Panel -> Credential Manager -> Windows Credentials.\r\n  3. Remove any saved credentials pointing to domain resources or intranet sites.\r\n  4. Run 'klist purge' in Command Prompt on the workstation to flush stale Kerberos tickets.\r\n  5. Click 'UNLOCK SELECTED USER' in this tool.",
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
                    sb.AppendLine(string.Format("  {0,-26} | YES - Domain logon confirmed at {1:yyyy-MM-dd HH:mm:ss} (Active Directory confirmed)", "Post-Unlock Logon (AD)", u.LastLogonTimestamp.Value));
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
                if (compItem.AssociatedIPs != null && compItem.AssociatedIPs.Count > 0)
                {
                    foreach (string assocIp in compItem.AssociatedIPs)
                    {
                        if (!string.IsNullOrEmpty(assocIp)) fallbacks.Add(assocIp);
                    }
                }
                if (!string.IsNullOrEmpty(_selectedComputer) && !_selectedComputer.Contains(".") && !string.IsNullOrEmpty(_domainName) && !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
                {
                    fallbacks.Add(_selectedComputer.Trim().TrimEnd('$', '.') + "." + _domainName);
                }
                RenderComputerAdDetails(_selectedComputer, clickSeq);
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
                    if (targetHost.Contains(".") && !Regex.IsMatch(targetHost, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"))
                    {
                        string shortHost = targetHost.Split('.')[0].Trim();
                        if (!string.IsNullOrEmpty(shortHost)) fallbacks.Add(shortHost);
                    }
                    if (!string.Equals(targetHost, ipItem.ComputerName, StringComparison.OrdinalIgnoreCase))
                    {
                        fallbacks.Add(ipItem.ComputerName);
                    }
                }

                _selectedComputer = targetHost;
                _btnRebootComputer.Enabled = true;

                int clickSeq = ++_quserLoadSeq;
                RenderComputerAdDetails(ipItem.ComputerName, clickSeq);
                QueryQUserAsync(_selectedComputer, clickSeq, fallbacks);
            }
        }

        private void RenderComputerAdDetails(string computerName, int detailSeq)
        {
            _rtbComputerDetails.Text = string.Format("Querying network status, DNS, and reverse PTR lookup for '{0}'...", computerName);

            List<string> associatedIps = null;
            if (_lstCallerComputers != null && _lstCallerComputers.SelectedItem != null)
            {
                CallerComputerItem curComp = _lstCallerComputers.SelectedItem as CallerComputerItem;
                if (curComp != null && curComp.AssociatedIPs != null && curComp.AssociatedIPs.Count > 0)
                {
                    associatedIps = new List<string>(curComp.AssociatedIPs);
                }
            }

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

                    // 1. Reverse DNS / Forward DNS resolution (timeout bounded)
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
                            IPHostEntry host = Dns.GetHostEntry(targetHost);
                            List<string> ips = new List<string>();
                            foreach (IPAddress ip in host.AddressList)
                            {
                                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                                    ips.Add(ip.ToString());
                            }
                            resolvedIp = ips.Count > 0 ? string.Join(", ", ips.ToArray()) : "(No IPv4 registered)";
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

                    // 2. Fast Ping Test (1000ms timeout)
                    try
                    {
                        using (Ping p = new Ping())
                        {
                            PingReply reply = p.Send(targetHost, 1000);
                            if (reply.Status == IPStatus.Success)
                            {
                                pingStatus = string.Format("ONLINE (Ping: {0} ms)", reply.RoundtripTime);
                            }
                            else
                            {
                                pingStatus = string.Format("OFFLINE / UNREACHABLE ({0})", reply.Status);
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
                                : Environment.GetEnvironmentVariable("USERDNSDOMAIN");
                            using (DirectoryEntry root = CreateLdapRootEntry(adDomain))
                            using (DirectorySearcher searcher = new DirectorySearcher(root))
                            {
                                searcher.Filter = string.Format("(&(objectCategory=computer)(sAMAccountName={0}$))", AppDomainHelper.EscapeLdapFilterValue(compLookupName));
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
            if (!string.IsNullOrEmpty(localShort))
            {
                if (string.Equals(target, localShort, StringComparison.OrdinalIgnoreCase) ||
                    target.StartsWith(localShort + ".", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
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

        private static bool ExecuteProcessWithCapture(string exePath, string arguments, int timeoutMs, out int exitCode, out string stdout, out string stderr, out string startError)
        {
            exitCode = -1;
            stdout = "";
            stderr = "";
            startError = null;
            try
            {
                if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath))
                {
                    startError = "System utility not found: " + (exePath ?? "(null)");
                    return false;
                }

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
                        try { proc.CancelOutputRead(); } catch { }
                        try { proc.CancelErrorRead(); } catch { }
                        try { proc.Kill(); } catch { }
                        startError = string.Format("{0} timed out after {1}s. Host may be offline or firewall/RPC is blocking remote session queries.", Path.GetFileName(exePath).ToUpperInvariant(), Math.Max(1, timeoutMs / 1000));
                        return false;
                    }

                    outDone.WaitOne(1000);
                    errDone.WaitOne(1000);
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

        private static bool TryExecuteQUser(string quserExe, string hostTarget, string targetAccount, bool queryLocalDirect, out List<QUserSessionItem> sessions, out string errText, out string diagNote)
        {
            sessions = new List<QUserSessionItem>();
            errText = null;
            diagNote = null;

            int exitCode;
            string output;
            string stderr;
            string startErr;
            string args = queryLocalDirect ? "" : ("/server:" + hostTarget);
            if (!ExecuteProcessWithCapture(quserExe, args, 2500, out exitCode, out output, out stderr, out startErr))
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

                    Match m = Regex.Match(trimmed, @"^\s*(?<user>\S+)(?:\s+(?<sess>\S+))?\s+(?<id>\d+)\s+(?<state>\S+)\s+(?<idle>\S+)(?:\s+(?<logon>.*))?$");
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
                            IsTargetUser = isTarget
                        });
                    }
                    else if (firstUnparsed == null)
                    {
                        firstUnparsed = trimmed;
                    }
                }
            }

            if (sessions.Count > 0)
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

        private static bool TryExecuteQWinsta(string qwinstaExe, string hostTarget, string targetAccount, bool queryLocalDirect, out List<QUserSessionItem> sessions, out int systemSessionCount, out string errText)
        {
            sessions = new List<QUserSessionItem>();
            systemSessionCount = 0;
            errText = null;

            int exitCode;
            string output;
            string stderr;
            string startErr;
            string args = queryLocalDirect ? "" : ("/server:" + hostTarget);
            if (!ExecuteProcessWithCapture(qwinstaExe, args, 2500, out exitCode, out output, out stderr, out startErr))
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

        private bool TryQuerySessionsFromEventLog(string targetServer, string targetAccount, out List<QUserSessionItem> sessions, out string diagNote)
        {
            sessions = new List<QUserSessionItem>();
            diagNote = null;

            try
            {
                using (EventLogSession evSession = CreateEventLogSession(targetServer))
                {
                    DateTime bootCutoff = DateTime.Now.AddDays(-7);
                    try
                    {
                        EventLogQuery bootQ = new EventLogQuery("System", PathType.LogName, "*[System[(EventID=6005)]]");
                        bootQ.ReverseDirection = true;
                        bootQ.Session = evSession;
                        using (EventLogReader bootR = new EventLogReader(bootQ))
                        {
                            using (EventRecord bootEvt = bootR.ReadEvent())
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
                        while ((rec = r.ReadEvent()) != null)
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
                                    UserName = cleanUser,
                                    SessionName = string.IsNullOrEmpty(addr) ? "console" : "rdp",
                                    SessionId = sid,
                                    State = stateLabel,
                                    IdleTime = string.IsNullOrEmpty(addr) ? "Console" : addr,
                                    LogonTime = string.Format("{0} (LSM Event {1})", timeStr, rec.Id),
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
                diagNote = "LSM EventLog: " + ex.Message;
                return false;
            }
        }

        private void QueryQUserAsync(string computerName, int? sharedSeq = null, IEnumerable<string> fallbackTargets = null)
        {
            if (string.IsNullOrEmpty(computerName)) return;

            int qSeq = sharedSeq.HasValue ? sharedSeq.Value : ++_quserLoadSeq;
            string cleanHost = CleanQUserTarget(computerName);

            if (!AppDomainHelper.IsValidRemoteTarget(cleanHost))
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
            candidates.Add(cleanHost);
            if (fallbackTargets != null)
            {
                foreach (string rawFb in fallbackTargets)
                {
                    if (candidates.Count >= 2) break;
                    string fb = CleanQUserTarget(rawFb);
                    if (!string.IsNullOrEmpty(fb) &&
                        AppDomainHelper.IsValidRemoteTarget(fb) &&
                        !candidates.Exists(c => string.Equals(c, fb, StringComparison.OrdinalIgnoreCase)))
                    {
                        candidates.Add(fb);
                    }
                }
            }

            string targetAccount = _selectedUser != null ? _selectedUser.SamAccountName : "";

            _lvSessions.Items.Clear();
            _btnLogoffUser.Enabled = false;
            _btnLogoffUser.Text = "LOG OFF USER SESSION";
            _isQuserBusy = true;
            UpdateProgressBarVisibility();
            _statusLabel.Text = string.Format("Querying active and disconnected sessions on {0} via QUSER (2.5s timeout)...", cleanHost);

            ThreadPool.QueueUserWorkItem(state =>
            {
                string quserExe = ResolveSystemToolPath("quser.exe");
                string qwinstaExe = ResolveSystemToolPath("qwinsta.exe");

                List<QUserSessionItem> sessions = new List<QUserSessionItem>();
                List<string> traceNotes = new List<string>();
                string firstError = null;
                string lastError = null;
                string zeroTarget = null;
                string zeroDiag = null;
                string usedTarget = cleanHost;
                bool ok = false;

                for (int i = 0; i < candidates.Count; i++)
                {
                    if (this.IsDisposed || qSeq != _quserLoadSeq) return;
                    string candidate = candidates[i];
                    List<QUserSessionItem> curSessions;
                    string curError;
                    string curDiag;

                    bool curOk = TryExecuteQUser(quserExe, candidate, targetAccount, false, out curSessions, out curError, out curDiag);

                    // If targeting local workstation/server via remote RPC fails, query local Terminal Services directly
                    if ((!curOk || (curOk && curSessions.Count == 0)) && IsLocalMachineTarget(candidate))
                    {
                        List<QUserSessionItem> localSessions;
                        string localError;
                        string localDiag;
                        if (TryExecuteQUser(quserExe, candidate, targetAccount, true, out localSessions, out localError, out localDiag))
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

                    // Only cross-check qwinsta if quser actually reached the host (skip if RPC timed out / unavailable)
                    if ((!curOk && !IsQUserTimeoutOrRpcUnavailable(curError)) || (curOk && curSessions.Count == 0))
                    {
                        bool tryLocalQwinsta = IsLocalMachineTarget(candidate);
                        List<QUserSessionItem> qwSessions;
                        int qwSysCount;
                        string qwErr;
                        bool qwOk = TryExecuteQWinsta(qwinstaExe, candidate, targetAccount, false, out qwSessions, out qwSysCount, out qwErr);

                        if (!qwOk && tryLocalQwinsta)
                        {
                            List<QUserSessionItem> qwLocalSessions;
                            int qwLocalSys;
                            string qwLocalErr;
                            if (TryExecuteQWinsta(qwinstaExe, candidate, targetAccount, true, out qwLocalSessions, out qwLocalSys, out qwLocalErr))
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
                        }
                        else if (qwOk && qwSysCount > 0)
                        {
                            string baseNote = !string.IsNullOrEmpty(curDiag) ? curDiag : (!string.IsNullOrEmpty(curError) ? curError : "QUSER: 0 users");
                            curDiag = string.Format("{0}; QWINSTA: {1} system/listener session(s)", baseNote, qwSysCount);
                            curOk = true;
                        }
                        else if (!string.IsNullOrEmpty(qwErr))
                        {
                            traceNotes.Add(candidate + " qwinsta: " + qwErr);
                        }
                    }

                    if (curOk && curSessions.Count > 0)
                    {
                        sessions = curSessions;
                        usedTarget = candidate;
                        ok = true;
                        break;
                    }
                    else if (curOk)
                    {
                        if (zeroTarget == null)
                        {
                            zeroTarget = candidate;
                            zeroDiag = !string.IsNullOrEmpty(curDiag) ? curDiag : "0 active or disconnected sessions reported";
                        }
                        traceNotes.Add(candidate + ": " + (curDiag ?? "0 sessions"));
                        break;
                    }
                    else if (!string.IsNullOrEmpty(curError))
                    {
                        traceNotes.Add(candidate + ": " + curError);
                        if (firstError == null) firstError = curError;
                        lastError = curError;
                        if (IsQUserAccessDenied(curError))
                        {
                            break;
                        }
                    }
                }

                // Fallback: if QUSER/QWINSTA found 0 sessions (or hit Access Denied on an online host), check TerminalServices-LocalSessionManager Event Log
                if (!ok && (!IsQUserTimeoutOrRpcUnavailable(firstError) || zeroTarget != null) && !this.IsDisposed && qSeq == _quserLoadSeq)
                {
                    string evTarget = !string.IsNullOrEmpty(zeroTarget) ? zeroTarget : cleanHost;
                    List<QUserSessionItem> evSessions;
                    string evDiag;
                    if (TryQuerySessionsFromEventLog(evTarget, targetAccount, out evSessions, out evDiag))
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
                    finalError = !string.IsNullOrEmpty(firstError) ? firstError : (!string.IsNullOrEmpty(lastError) ? lastError : "Unable to query sessions via QUSER.");
                    if (IsQUserAccessDenied(finalError))
                    {
                        finalError += " (Ensure AllowRemoteRPC=1 or local admin permissions on target).";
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
                            item.SubItems.Add(s.IsTargetUser ? "TARGET" : usedTarget);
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

                        _statusLabel.Text = string.Format("QUSER returned {0} session(s) on {1}.", sessions.Count, usedTarget);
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

            _btnLogoffUser.Enabled = true;
            _btnLogoffUser.Text = string.Format("LOG OFF '{0}'", _selectedSession.UserName.ToUpper());
            _statusLabel.Text = string.Format("Session {0} for user '{1}' on {2} selected (State: {3}). Click button below to log off this session.",
                _selectedSession.SessionId, _selectedSession.UserName, _selectedComputer, _selectedSession.State);
        }

        private void LogoffUserClick(object sender, EventArgs e)
        {
            if (_selectedSession == null || string.IsNullOrEmpty(_selectedComputer)) return;
            if (!AppDomainHelper.IsValidSessionId(_selectedSession.SessionId) || !AppDomainHelper.IsValidRemoteTarget(_selectedComputer))
            {
                MessageBox.Show("Invalid session ID or target computer name for remote logoff.", "Validation Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string confirmMsg = string.Format(
                "REMOTE LOGOFF\r\n\r\n" +
                "User:        {0}\r\n" +
                "Computer:    {1}\r\n" +
                "Session ID:  {2}\r\n" +
                "State:       {3}\r\n\r\n" +
                "This will immediately terminate the user's session on the remote computer.\r\n" +
                "Are you sure you want to proceed?",
                _selectedSession.UserName, _selectedComputer, _selectedSession.SessionId, _selectedSession.State);

            DialogResult confirm = MessageBox.Show(confirmMsg, "CONFIRM REMOTE LOGOFF", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            try
            {
                string logoffExe = ResolveSystemToolPath("logoff.exe");
                string logoffArgs = string.Format("{0} /server:{1}", _selectedSession.SessionId.Trim(), _selectedComputer.Trim());

                int exitCode;
                string stdout;
                string stderr;
                string startErr;
                bool started = ExecuteProcessWithCapture(logoffExe, logoffArgs, 8000, out exitCode, out stdout, out stderr, out startErr);

                if (started && exitCode == 0)
                {
                    MessageBox.Show(string.Format("User '{0}' (Session {1}) has been logged off from {2}.", _selectedSession.UserName, _selectedSession.SessionId, _selectedComputer), "Logoff Successful", MessageBoxButtons.OK, MessageBoxIcon.Information);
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
                        extraGuidance = "\r\n\r\nNote: Windows 10/11 workstations often block remote Terminal Services RPC (AllowRemoteRPC=0) or require administrative privileges on the target. Verify AllowRemoteRPC=1 / firewall rights or use 'REBOOT SELECTED COMPUTER' to clear locked sessions.";
                    }

                    MessageBox.Show(
                        string.Format("Unable to remotely log off Session {0} ({1}) on {2}.\r\n\r\nDetails: {3}{4}",
                            _selectedSession.SessionId, _selectedSession.UserName, _selectedComputer, rawErr, extraGuidance),
                        "Remote Logoff Notice",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to log off session: " + ex.Message, "Logoff Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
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
                string.Format("Do you want to unlock the account '{0}' in Active Directory?\r\n\r\nThis clears the account lockout only. It does not change the password.", sam),
                "Confirm Account Unlock",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (confirm != DialogResult.Yes) return;

            try
            {
                // Native LDAP unlock: set lockoutTime = 0
                using (DirectorySearcher searcher = CreateDirectorySearcher(_domainName))
                {
                    searcher.Filter = string.Format("(&(objectCategory=person)(objectClass=user)(samaccountname={0}))", AppDomainHelper.EscapeLdapFilterValue(sam));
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

                    try
                    {
                        using (PrincipalContext ctx = CreatePrincipalContext(_domainName))
                        {
                            using (UserPrincipal user = UserPrincipal.FindByIdentity(ctx, sam))
                            {
                                if (user != null)
                                {
                                    user.SetPassword(newPassword);
                                    if (dlg.MustChangePasswordAtNextLogon)
                                    {
                                        user.ExpirePasswordNow();
                                    }
                                    user.Save();
                                    MessageBox.Show(string.Format("The password for '{0}' was reset successfully in Active Directory.{1}",
                                        sam,
                                        dlg.MustChangePasswordAtNextLogon ? "\r\n(User must change password at next logon)." : ""),
                                        "Password Reset Complete", MessageBoxButtons.OK, MessageBoxIcon.Information);
                                }
                                else
                                {
                                    MessageBox.Show("User principal not found: " + sam, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show("Failed to reset password: " + ex.Message, "Password Reset Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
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

            bool isIp = Regex.IsMatch(_selectedComputer, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$") || _selectedComputer.StartsWith("IP: ", StringComparison.OrdinalIgnoreCase);
            if (isIp)
            {
                MessageBox.Show("Remote reboot cannot be executed against IP address infrastructure targets. Select a managed Windows workstation or server.", "Reboot Skipped", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string cleanHost = _selectedComputer.Trim();
            if (!AppDomainHelper.IsValidRemoteTarget(cleanHost))
            {
                MessageBox.Show("Invalid target computer name for remote reboot.", "Validation Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            int activeCount = 0;
            foreach (ListViewItem lvi in _lvSessions.Items)
            {
                if (lvi.Tag is QUserSessionItem) activeCount++;
            }
            string warning = string.Format(
                "REMOTE COMPUTER RESTART\r\n\r\n" +
                "You are about to restart: {0}\r\n\r\n" +
                "SAFETY CHECK:\r\n" +
                "QUSER detected {1} session(s) currently on this PC.\r\n" +
                "Rebooting will terminate work for ALL currently logged-in users.\r\n\r\n" +
                "Are you absolutely sure you want to restart {0}?",
                cleanHost, activeCount);

            DialogResult confirm = MessageBox.Show(warning, "CONFIRM REMOTE COMPUTER REBOOT", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            try
            {
                string shutdownExe = ResolveSystemToolPath("shutdown.exe");
                string shutdownArgs = string.Format("/r /m \\\\{0} /t 10 /d p:4:1 /c \"Remote restart initiated by Account Lockout Helper.\"", cleanHost);

                int exitCode;
                string stdout;
                string stderr;
                string startErr;
                bool started = ExecuteProcessWithCapture(shutdownExe, shutdownArgs, 8000, out exitCode, out stdout, out stderr, out startErr);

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
                        extraGuidance = "\r\n\r\nNote: Verify your signed-in domain account has administrative permissions and Remote Shutdown / firewall rights on " + cleanHost + ".";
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
            _btnUpdate.Click += (s, e) => StartDownloadAndSelfUpdate();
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
                        "Account Lockout Helper - Domain-Joined Zero-EDR Edition v{0}\r\n\r\n" +
                        "- Native Integrated Windows Authentication only (zero credential vaults, zero DPAPI, zero P/Invoke)\r\n" +
                        "- Fast 7-day default lookback window with instant account filter & bounded multi-DC forensics\r\n" +
                        "- Native QUSER, QWINSTA, and LSM EventLog session detection with remote logoff & reboot\r\n" +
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
                GitHubReleaseCheckResult checkRes = AppDomainHelper.QueryGitHubLatestRelease(repo, _currentVersion, true);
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
                string stagingDir = Path.Combine(AppDomainHelper.AppDataRoot, "Updates");
                if (!Directory.Exists(stagingDir)) Directory.CreateDirectory(stagingDir);
                string newExePath = Path.Combine(stagingDir, "AccountLockoutHelper_new.exe");
                string error = null;

                try
                {
                    try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls; } catch { }

                    if (!AppDomainHelper.IsValidGitHubRepoSlug(repo))
                    {
                        throw new Exception("Invalid GitHub repository slug. Expected format: owner/repo.");
                    }

                    bool downloadSuccess = false;

                    if (!string.IsNullOrEmpty(exeDownloadUrl))
                    {
                        if (!AppDomainHelper.IsAllowedGitHubUrl(exeDownloadUrl))
                        {
                            throw new Exception("Blocked release asset download URL outside official GitHub domains.");
                        }

                        AppendLog("[DOWNLOAD] Downloading compiled executable asset from GitHub...");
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
                        AppendLog("[PULL] Pulling source code (Program-Code.cs) from GitHub...");
                        string rawCsUrl = string.Format("https://raw.githubusercontent.com/{0}/main/Program-Code.cs", repo);
                        string tempCsPath = Path.Combine(stagingDir, "Program-Code_new.cs");

                        using (WebClient wc = new WebClient())
                        {
                            wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater");
                            try
                            {
                                wc.DownloadFile(rawCsUrl, tempCsPath);
                            }
                            catch
                            {
                                string rawCsMaster = string.Format("https://raw.githubusercontent.com/{0}/master/Program-Code.cs", repo);
                                wc.DownloadFile(rawCsMaster, tempCsPath);
                            }
                        }

                        if (!File.Exists(tempCsPath) || new FileInfo(tempCsPath).Length < 5000)
                        {
                            throw new Exception("Downloaded Program-Code.cs file is missing or corrupt.");
                        }

                        string sourceCheck = File.ReadAllText(tempCsPath);
                        if (!sourceCheck.Contains("namespace DomainLockoutHelper") || !sourceCheck.Contains("APP_VERSION"))
                        {
                            try { File.Delete(tempCsPath); } catch { }
                            throw new Exception("Downloaded Program-Code.cs failed structural integrity check.");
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
                            "/target:winexe /platform:anycpu /optimize+ /out:\"{0}\" \"{1}\" /reference:System.dll,System.Core.dll,System.DirectoryServices.dll,System.DirectoryServices.AccountManagement.dll,System.Windows.Forms.dll,System.Drawing.dll",
                            newExePath,
                            tempCsPath);

                        ProcessStartInfo cscPsi = new ProcessStartInfo(cscPath, cscArgs);
                        cscPsi.CreateNoWindow = true;
                        cscPsi.UseShellExecute = false;
                        cscPsi.RedirectStandardOutput = true;
                        cscPsi.RedirectStandardError = true;

                        using (Process cscProc = Process.Start(cscPsi))
                        {
                            string cscOut = cscProc.StandardOutput.ReadToEnd();
                            string cscErr = cscProc.StandardError.ReadToEnd();
                            cscProc.WaitForExit();

                            if (cscProc.ExitCode != 0 || !File.Exists(newExePath))
                            {
                                throw new Exception("Compilation failed (Exit " + cscProc.ExitCode + "):\r\n" + cscOut + "\r\n" + cscErr);
                            }
                        }

                        AppendLog("[COMPILE] Compilation succeeded: New AccountLockoutHelper.exe generated.");
                        try { File.Delete(tempCsPath); } catch { }
                    }

                    string currentExePath = Application.ExecutablePath;
                    string backupExePath = Path.Combine(stagingDir, "AccountLockoutHelper_prev.exe");
                    AppendLog("[SWAP] Updating executable cleanly in place...");

                    try { if (File.Exists(backupExePath)) File.Delete(backupExePath); } catch { }
                    File.Move(currentExePath, backupExePath);
                    File.Copy(newExePath, currentExePath, true);
                    try { File.Delete(newExePath); } catch { }

                    AppendLog("[RESTART] Launching updated AccountLockoutHelper.exe...", Color.FromArgb(22, 163, 74));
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
