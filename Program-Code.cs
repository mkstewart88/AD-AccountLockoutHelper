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
//    csc.exe /target:winexe /platform:anycpu /optimize+ /win32manifest:app.manifest
//    /out:AccountLockoutHelper.exe Program-Code.cs /reference:System.dll,System.Core.dll,
//    System.DirectoryServices.dll,System.DirectoryServices.AccountManagement.dll,
//    System.Windows.Forms.dll,System.Drawing.dll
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

[assembly: AssemblyTitle("Account Lockout Helper")]
[assembly: AssemblyDescription("Active Directory Account Lockout Diagnostic Tool")]
[assembly: AssemblyConfiguration("")]
[assembly: AssemblyCompany("AD Account Lockout Helper Project")]
[assembly: AssemblyProduct("Account Lockout Helper")]
[assembly: AssemblyCopyright("Copyright (c) 2026 The Domain Lockout Helper Project Contributors")]
[assembly: AssemblyTrademark("")]
[assembly: AssemblyCulture("")]
[assembly: AssemblyVersion("1.2.1.0")]
[assembly: AssemblyFileVersion("1.2.1.0")]
[assembly: ComVisible(false)]

namespace DomainLockoutHelper
{
    public class Program
    {
        [STAThread]
        public static void Main()
        {
            CleanupStaleUpdateFiles();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }

        private static void CleanupStaleUpdateFiles()
        {
            try
            {
                string exePath = Application.ExecutablePath;
                if (string.IsNullOrEmpty(exePath)) return;
                string oldPath = exePath + ".old";
                string tmpPath = exePath + ".update.tmp";
                if (File.Exists(oldPath)) { try { File.Delete(oldPath); } catch { } }
                if (File.Exists(tmpPath)) { try { File.Delete(tmpPath); } catch { } }
            }
            catch { }
        }
    }

    public class DomainPolicyInfo
    {
        public int? LockoutThreshold { get; set; }
        public string LockoutDurationText { get; set; }
        public string ObservationWindowText { get; set; }
        public string MaxPasswordAgeText { get; set; }
        public int? MinPasswordLength { get; set; }
        public string SourceDC { get; set; }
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
        public DateTime? PasswordExpires { get; set; }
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
            IPAddress parsedIp;
            bool isIp = IPAddress.TryParse(ComputerName, out parsedIp);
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
                string ipSuffix = "";
                if (AssociatedIPs != null && AssociatedIPs.Count > 0)
                {
                    ipSuffix = " (" + string.Join(", ", AssociatedIPs.ToArray()) + ")";
                }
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
        public string LiveHost { get; set; }
        public string QuerySource { get; set; }
    }

    public class HistoricalAdInfo
    {
        public bool IsDisabled { get; set; }
        public string DisplayName { get; set; }
        public string UserPrincipalName { get; set; }
        public string EmailAddress { get; set; }
        public string Department { get; set; }
        public string Title { get; set; }
        public int BadPasswordCount { get; set; }
        public DateTime? PasswordLastSet { get; set; }
        public DateTime? PasswordExpires { get; set; }
        public DateTime? LastBadPasswordAttempt { get; set; }
        public DateTime? LastLogonTimestamp { get; set; }
        public DateTime? AccountExpires { get; set; }
        public bool MustChangePasswordAtNextLogon { get; set; }
        public bool PasswordNeverExpires { get; set; }
        public List<string> MemberOfGroups { get; set; }
        public string ResultantPSO { get; set; }

        public HistoricalAdInfo()
        {
            MemberOfGroups = new List<string>();
        }
    }

    public class MainForm : Form
    {
        private List<UserRecord> _currentLockedUsers = new List<UserRecord>();
        private List<UserRecord> _historicalUsers = new List<UserRecord>();
        private List<string> _discoveredDCs = new List<string>();
        private string _domainName = null;
        private string _pdcName = null;
        private DomainPolicyInfo _domainPolicy = null;
        private UserRecord _selectedUser = null;
        private string _selectedComputer = null;
        private QUserSessionItem _selectedSession = null;
        private bool _isRefreshing = false;
        private bool _suppressAccountSelection = false;
        private bool _suppressComputerSelection = false;
        private bool _suppressScanWindowChange = false;
        private int _scanWindowDays = 7;
        private int _scanLoadSeq = 0;
        private int _computerQuerySeq = 0;
        private int _quserQuerySeq = 0;
        private int _forensicsQuerySeq = 0;
        private int _callerRenderSeq = 0;
        private Dictionary<string, string> _ptrCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly object _ptrCacheLock = new object();
        private Button _btnQuickRefresh;
        private Font _monoRegular;
        private Font _monoBold;

        // Custom Domain & Credential Authentication (supports non-domain joined PCs)
        private string _customDomain = null;
        private string _customUsername = null;
        private string _customPassword = null;
        private bool _useCustomCredentials = false;
        private string _savedDomain = "";
        private string _savedUsername = "";
        private Button _btnSwitchDomain;

        // Application Updater & GitHub Configuration
        public const string APP_VERSION = "1.2.1";
        private string _savedGitHubRepo = "mkstewart88/AD-AccountLockoutHelper";
        private Button _btnGitHub;
        private Button _btnUpdate;
        private bool _updateAvailable = false;
        private string _availableUpdateVersion = null;

        // UI Controls - Column 1: Accounts
        private TextBox _txtAccountFilter;
        private ComboBox _cboScanWindow;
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

        // Theme Support
        private bool _isDarkMode = false;
        private Button _btnThemeToggle;
        private Panel _headerPanel;
        private Label _lblTitle;
        private StatusStrip _statusStrip;
        private ToolTip _toolTip;

        public MainForm()
        {
            LoadSavedSettings();
            InitializeComponent();
            if (_isDarkMode) ApplyTheme(true);
        }

        private void InitializeComponent()
        {
            _toolTip = new ToolTip();
            _monoRegular = GetMonospaceFont(9F);
            _monoBold = CreateFontVariant(_monoRegular, FontStyle.Bold);
            this.Text = "Account Lockout Helper & Root Cause Investigator (v" + APP_VERSION + ")";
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

            // Group 1: Version Badge & GitHub Octocat Icon (right-aligned left of Dark Mode)
            _btnUpdate = new Button();
            _btnUpdate.UseMnemonic = false;
            _btnUpdate.Text = "v" + APP_VERSION;
            _btnUpdate.Size = new Size(82, 34);
            _btnUpdate.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnUpdate.Location = new Point(headerPanel.Width - 623, 16);
            _btnUpdate.BackColor = Color.FromArgb(224, 242, 254);
            _btnUpdate.ForeColor = Color.FromArgb(3, 105, 161);
            _btnUpdate.FlatStyle = FlatStyle.Flat;
            _btnUpdate.FlatAppearance.BorderColor = Color.FromArgb(125, 211, 252);
            _btnUpdate.Font = new Font("Segoe UI Semibold", 9F);
            _btnUpdate.Cursor = Cursors.Hand;
            _btnUpdate.Click += (s, e) => CheckForUpdatesClick(s, e);
            _toolTip.SetToolTip(_btnUpdate, "Check GitHub for the latest release, view changelog, and update safely.");

            _btnGitHub = new Button();
            _btnGitHub.Text = "";
            _btnGitHub.Size = new Size(38, 34);
            _btnGitHub.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnGitHub.Location = new Point(headerPanel.Width - 531, 16);
            _btnGitHub.BackColor = Color.FromArgb(241, 245, 249);
            _btnGitHub.ForeColor = Color.FromArgb(15, 23, 42);
            _btnGitHub.FlatStyle = FlatStyle.Flat;
            _btnGitHub.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnGitHub.Cursor = Cursors.Hand;
            _btnGitHub.Paint += PaintGitHubOctocat;
            _btnGitHub.Click += (s, e) => OpenGitHubClick(s, e);
            _toolTip.SetToolTip(_btnGitHub, "Open GitHub repository in your default web browser.");

            // Group 2: Display & Environment
            _btnThemeToggle = new Button();
            _btnThemeToggle.Text = "Dark Mode";
            _btnThemeToggle.Size = new Size(104, 34);
            _btnThemeToggle.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnThemeToggle.Location = new Point(headerPanel.Width - 483, 16);
            _btnThemeToggle.BackColor = Color.FromArgb(241, 245, 249);
            _btnThemeToggle.ForeColor = Color.FromArgb(15, 23, 42);
            _btnThemeToggle.FlatStyle = FlatStyle.Flat;
            _btnThemeToggle.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnThemeToggle.Font = new Font("Segoe UI Semibold", 9F);
            _btnThemeToggle.Cursor = Cursors.Hand;
            _btnThemeToggle.Click += (s, e) => ToggleDarkMode();
            _toolTip.SetToolTip(_btnThemeToggle, "Toggle between Dark Mode and Light Mode for server rooms and low-light environments.");

            _btnSwitchDomain = new Button();
            _btnSwitchDomain.Text = "Switch Domain / Auth";
            _btnSwitchDomain.Size = new Size(162, 34);
            _btnSwitchDomain.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnSwitchDomain.Location = new Point(headerPanel.Width - 369, 16);
            _btnSwitchDomain.BackColor = Color.FromArgb(241, 245, 249);
            _btnSwitchDomain.ForeColor = Color.FromArgb(15, 23, 42);
            _btnSwitchDomain.FlatStyle = FlatStyle.Flat;
            _btnSwitchDomain.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            _btnSwitchDomain.Font = new Font("Segoe UI Semibold", 9F);
            _btnSwitchDomain.Cursor = Cursors.Hand;
            _btnSwitchDomain.Click += (s, e) => SwitchDomainClick(s, e);
            _toolTip.SetToolTip(_btnSwitchDomain, "Connect to a target domain or enter credentials (supports non-domain joined computers).");

            // Group 3: Primary Standalone Action
            _btnQuickRefresh = new Button();
            _btnQuickRefresh.Text = "Refresh Forensics (F5)";
            _btnQuickRefresh.Size = new Size(185, 34);
            _btnQuickRefresh.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnQuickRefresh.Location = new Point(headerPanel.Width - 197, 16);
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
            headerPanel.Controls.Add(_btnSwitchDomain);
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
            _txtAccountFilter.TextChanged += (s, e) => PopulateAccountLists(_selectedUser);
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
                if (!_isRefreshing)
                {
                    StartRefreshAsync();
                }
            };
            _toolTip.SetToolTip(_cboScanWindow, "Security Event Log lookback window (default: 7 Days). Changing this triggers a refresh.");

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
            _rtbAccountDetails.Font = _monoRegular;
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
            _rtbComputerDetails.Font = _monoRegular;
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
            lblSessionHelp.Text = "Shows all sessions reported on the selected computer. The investigated account is highlighted as TARGET. Select any session to enable remote logoff (verify carefully on shared PCs).";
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

            this.Shown += (s, e) =>
            {
                StartRefreshAsync();
                StartStartupUpdateCheckAsync();
            };
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == Keys.F5)
            {
                if (!_isRefreshing)
                {
                    StartRefreshAsync();
                }
                return true;
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            _customPassword = null;
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_toolTip != null) { _toolTip.Dispose(); _toolTip = null; }
                if (_monoBold != null && _monoBold != _monoRegular) { _monoBold.Dispose(); _monoBold = null; }
                if (_monoRegular != null) { _monoRegular.Dispose(); _monoRegular = null; }
            }
            base.Dispose(disposing);
        }

        private void SafeBeginInvoke(Action action)
        {
            if (action == null || this.IsDisposed || !this.IsHandleCreated) return;
            try
            {
                this.BeginInvoke(action);
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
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
            if (_btnGitHub != null)
            {
                _btnGitHub.BackColor = dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
                _btnGitHub.ForeColor = dark ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
                _btnGitHub.FlatAppearance.BorderColor = dark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);
                _btnGitHub.Invalidate();
            }
            if (_btnSwitchDomain != null)
            {
                _btnSwitchDomain.BackColor = dark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(241, 245, 249);
                _btnSwitchDomain.ForeColor = dark ? Color.FromArgb(241, 245, 249) : Color.FromArgb(15, 23, 42);
                _btnSwitchDomain.FlatAppearance.BorderColor = dark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(203, 213, 225);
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
            UpdateHeaderUpdateButtonState(_updateAvailable, _availableUpdateVersion);
            if (_btnGitHub != null) _btnGitHub.Invalidate();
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
                    else if (b == _btnUpdate)
                    {
                        // Styled by UpdateHeaderUpdateButtonState()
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
            bool foundDarkInRegistry = false;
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
                            foundDarkInRegistry = true;
                        }
                    }
                }
            }
            catch { }

            if (string.IsNullOrEmpty(_savedDomain) || string.IsNullOrEmpty(_savedUsername) || !foundDarkInRegistry)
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
                            else if (line.StartsWith("DarkMode=", StringComparison.OrdinalIgnoreCase) && !foundDarkInRegistry)
                            {
                                string ds = line.Substring("DarkMode=".Length).Trim();
                                _isDarkMode = ds == "1" || ds.Equals("true", StringComparison.OrdinalIgnoreCase);
                            }
                        }
                    }
                }
                catch { }
            }

            // Auto-migrate legacy repository name and validate owner/repo format
            if (!IsValidGitHubRepo(_savedGitHubRepo) || _savedGitHubRepo.Equals("mkstewart88/Account-Lockout-Helper", StringComparison.OrdinalIgnoreCase))
            {
                _savedGitHubRepo = "mkstewart88/AD-AccountLockoutHelper";
            }
        }

        private void SaveSettings(string domain, string username, string repo = null)
        {
            _savedDomain = domain ?? "";
            _savedUsername = username ?? "";
            if (!string.IsNullOrEmpty(repo) && IsValidGitHubRepo(repo))
            {
                _savedGitHubRepo = repo.Trim();
            }

            // 1. Registry persistence in HKCU (primary)
            bool savedToRegistry = false;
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
                        savedToRegistry = true;
                    }
                }
            }
            catch { }

            // 2. Local AppData file fallback only if Registry write fails
            if (!savedToRegistry)
            {
                try
                {
                    string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                    string folder = Path.Combine(appData, "AccountLockoutHelper");
                    if (!Directory.Exists(folder)) Directory.CreateDirectory(folder);
                    string iniPath = Path.Combine(folder, "settings.ini");
                    File.WriteAllText(iniPath, string.Format("LastDomain={0}\r\nLastUsername={1}\r\nLastGitHubRepo={2}\r\nDarkMode={3}\r\n", _savedDomain, _savedUsername, _savedGitHubRepo, _isDarkMode ? "1" : "0"));
                }
                catch { }
            }
        }

        public static bool IsValidGitHubRepo(string repo)
        {
            if (string.IsNullOrEmpty(repo)) return false;
            return Regex.IsMatch(repo.Trim(), @"^[A-Za-z0-9][A-Za-z0-9_.\-]*/[A-Za-z0-9][A-Za-z0-9_.\-]*$");
        }

        private static string EscapeLdapFilter(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            StringBuilder sb = new StringBuilder(value.Length + 8);
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                switch (c)
                {
                    case '\\': sb.Append(@"\5c"); break;
                    case '*': sb.Append(@"\2a"); break;
                    case '(': sb.Append(@"\28"); break;
                    case ')': sb.Append(@"\29"); break;
                    case '\0': sb.Append(@"\00"); break;
                    default: sb.Append(c); break;
                }
            }
            return sb.ToString();
        }

        private static string FormatXPathLiteral(string value)
        {
            if (value == null) return "''";
            string xmlSafe = value.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
            if (xmlSafe.IndexOf('\'') < 0)
            {
                return "'" + xmlSafe + "'";
            }
            if (xmlSafe.IndexOf('"') < 0)
            {
                return "\"" + xmlSafe + "\"";
            }
            return null;
        }

        private static string DecodeXmlEntities(string value)
        {
            if (string.IsNullOrEmpty(value) || value.IndexOf('&') < 0) return value;
            string s = Regex.Replace(value, @"&#x([0-9A-Fa-f]+);", delegate(Match m)
            {
                int code;
                if (int.TryParse(m.Groups[1].Value, System.Globalization.NumberStyles.HexNumber, null, out code) &&
                    code >= 0 && code <= 0x10FFFF && !(code >= 0xD800 && code <= 0xDFFF))
                    return char.ConvertFromUtf32(code);
                return m.Value;
            });
            s = Regex.Replace(s, @"&#([0-9]+);", delegate(Match m)
            {
                int code;
                if (int.TryParse(m.Groups[1].Value, out code) &&
                    code >= 0 && code <= 0x10FFFF && !(code >= 0xD800 && code <= 0xDFFF))
                    return char.ConvertFromUtf32(code);
                return m.Value;
            });
            return s.Replace("&lt;", "<")
                    .Replace("&gt;", ">")
                    .Replace("&quot;", "\"")
                    .Replace("&apos;", "'")
                    .Replace("&amp;", "&");
        }

        private static bool IsIpAddress(string target)
        {
            if (string.IsNullOrEmpty(target)) return false;
            IPAddress parsed;
            return IPAddress.TryParse(target.Trim(), out parsed);
        }

        private static bool IsValidHostTarget(string host)
        {
            if (string.IsNullOrEmpty(host) || host.Length > 255) return false;
            return Regex.IsMatch(host, @"^[A-Za-z0-9][A-Za-z0-9.\-]*$");
        }

        private static bool IsValidSessionId(string sessionId)
        {
            if (string.IsNullOrEmpty(sessionId)) return false;
            return Regex.IsMatch(sessionId.Trim(), @"^\d+$");
        }

        private static Font CreateFontVariant(Font baseFont, FontStyle style)
        {
            if (baseFont == null) return null;
            if (baseFont.Style == style) return baseFont;
            try
            {
                return new Font(baseFont, style);
            }
            catch
            {
                return baseFont;
            }
        }

        private static void RunBoundedParallel<T>(IList<T> items, int maxConcurrency, Action<T> workerAction)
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

        private static void RunProcessWithTimeout(string fileName, string arguments, int timeoutMs, out string stdout, out string stderr, out int exitCode, out bool timedOut)
        {
            StringBuilder outBuf = new StringBuilder();
            StringBuilder errBuf = new StringBuilder();
            object outLock = new object();
            object errLock = new object();
            stdout = "";
            stderr = "";
            exitCode = -1;
            timedOut = false;

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = fileName;
            psi.Arguments = arguments;
            psi.CreateNoWindow = true;
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;

            using (Process proc = new Process())
            {
                proc.StartInfo = psi;
                proc.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
                {
                    if (e.Data != null)
                    {
                        lock (outLock) { outBuf.AppendLine(e.Data); }
                    }
                };
                proc.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
                {
                    if (e.Data != null)
                    {
                        lock (errLock) { errBuf.AppendLine(e.Data); }
                    }
                };

                proc.Start();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();

                if (!proc.WaitForExit(timeoutMs))
                {
                    timedOut = true;
                    try { proc.Kill(); } catch { }
                    try { proc.WaitForExit(2000); } catch { }
                }
                else
                {
                    // Parameterless WaitForExit ensures async output buffers finish flushing
                    proc.WaitForExit();
                    exitCode = proc.ExitCode;
                }
            }

            lock (outLock) { stdout = outBuf.ToString(); }
            lock (errLock) { stderr = errBuf.ToString(); }
        }

        private static string FormatAdInterval(long interval100ns, string zeroText)
        {
            if (interval100ns == 0 || interval100ns == long.MinValue) return zeroText;
            double abs100ns = (interval100ns < 0) ? -(double)interval100ns : (double)interval100ns;
            double totalMinutes = abs100ns / 600000000.0;
            if (totalMinutes >= 1440.0)
            {
                double days = totalMinutes / 1440.0;
                return (Math.Abs(days - Math.Round(days)) < 0.01)
                    ? string.Format("{0:F0} day(s)", days)
                    : string.Format("{0:F1} days", days);
            }
            if (totalMinutes >= 60.0)
            {
                double hours = totalMinutes / 60.0;
                return (Math.Abs(hours - Math.Round(hours)) < 0.01)
                    ? string.Format("{0:F0} hour(s)", hours)
                    : string.Format("{0:F1} hours", hours);
            }
            return string.Format("{0:F0} minute(s)", totalMinutes);
        }

        private DomainPolicyInfo FetchDomainPolicy(string targetServerOrDomain)
        {
            try
            {
                string rootDsePath = !string.IsNullOrEmpty(targetServerOrDomain) && !targetServerOrDomain.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                    ? "LDAP://" + targetServerOrDomain + "/RootDSE"
                    : "LDAP://RootDSE";

                string defaultNc = null;
                string dnsHost = null;
                using (DirectoryEntry rootDse = GetDirectoryEntryFromPath(rootDsePath))
                {
                    if (rootDse.Properties["defaultNamingContext"] != null && rootDse.Properties["defaultNamingContext"].Count > 0)
                        defaultNc = rootDse.Properties["defaultNamingContext"][0].ToString();
                    if (rootDse.Properties["dnsHostName"] != null && rootDse.Properties["dnsHostName"].Count > 0)
                        dnsHost = rootDse.Properties["dnsHostName"][0].ToString();
                }

                if (string.IsNullOrEmpty(defaultNc)) return null;

                string domainNcPath = !string.IsNullOrEmpty(targetServerOrDomain) && !targetServerOrDomain.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                    ? string.Format("LDAP://{0}/{1}", targetServerOrDomain, defaultNc)
                    : "LDAP://" + defaultNc;

                using (DirectoryEntry domEntry = GetDirectoryEntryFromPath(domainNcPath))
                {
                    domEntry.RefreshCache(new string[] { "lockoutThreshold", "lockoutDuration", "lockoutObservationWindow", "maxPwdAge", "minPwdLength" });
                    DomainPolicyInfo info = new DomainPolicyInfo();
                    info.SourceDC = !string.IsNullOrEmpty(dnsHost) ? dnsHost : targetServerOrDomain;

                    if (domEntry.Properties["lockoutThreshold"].Count > 0)
                        info.LockoutThreshold = Convert.ToInt32(domEntry.Properties["lockoutThreshold"][0]);
                    if (domEntry.Properties["lockoutDuration"].Count > 0)
                        info.LockoutDurationText = FormatAdInterval(GetInt64FromLargeInt(domEntry.Properties["lockoutDuration"][0]), "Until administrator unlocks");
                    if (domEntry.Properties["lockoutObservationWindow"].Count > 0)
                        info.ObservationWindowText = FormatAdInterval(GetInt64FromLargeInt(domEntry.Properties["lockoutObservationWindow"][0]), "0 minutes");
                    if (domEntry.Properties["maxPwdAge"].Count > 0)
                        info.MaxPasswordAgeText = FormatAdInterval(GetInt64FromLargeInt(domEntry.Properties["maxPwdAge"][0]), "Never expires");
                    if (domEntry.Properties["minPwdLength"].Count > 0)
                        info.MinPasswordLength = Convert.ToInt32(domEntry.Properties["minPwdLength"][0]);

                    return info;
                }
            }
            catch
            {
                return null;
            }
        }

        private DirectoryEntry CreateLdapRootEntry(string domainOverride = null)
        {
            string targetDom = !string.IsNullOrEmpty(domainOverride) && !domainOverride.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                ? domainOverride
                : (!string.IsNullOrEmpty(_customDomain) ? _customDomain : _domainName);

            AuthenticationTypes authFlags = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;
            if (_useCustomCredentials && !string.IsNullOrEmpty(_customUsername))
            {
                string path = !string.IsNullOrEmpty(targetDom) ? "LDAP://" + targetDom : "LDAP://RootDSE";
                return new DirectoryEntry(path, _customUsername, _customPassword, authFlags);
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

        private DirectoryEntry GetDirectoryEntryFromPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return new DirectoryEntry();
            AuthenticationTypes authFlags = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;
            if (_useCustomCredentials && !string.IsNullOrEmpty(_customUsername))
            {
                return new DirectoryEntry(path, _customUsername, _customPassword, authFlags);
            }
            else
            {
                return new DirectoryEntry(path, null, null, authFlags);
            }
        }

        private EventLogSession CreateEventLogSession(string targetServer, string defaultDomain)
        {
            return CreateEventLogSession(targetServer, defaultDomain, SessionAuthentication.Default);
        }

        private EventLogSession CreateEventLogSession(string targetServer, string defaultDomain, SessionAuthentication authMode)
        {
            if (_useCustomCredentials && !string.IsNullOrEmpty(_customUsername) && _customPassword != null)
            {
                string dom = !string.IsNullOrEmpty(defaultDomain) && !defaultDomain.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                    ? defaultDomain
                    : _customDomain;
                string user = _customUsername;
                if (user.Contains("\\"))
                {
                    string[] parts = user.Split(new char[] { '\\' }, 2);
                    dom = parts[0];
                    user = parts[1];
                }
                else if (user.Contains("@"))
                {
                    string[] parts = user.Split(new char[] { '@' }, 2);
                    user = parts[0];
                    dom = parts[1];
                }

                SecureString secPass = new SecureString();
                try
                {
                    for (int i = 0; i < _customPassword.Length; i++)
                    {
                        secPass.AppendChar(_customPassword[i]);
                    }
                    secPass.MakeReadOnly();
                    return new EventLogSession(targetServer, dom, user, secPass, authMode);
                }
                finally
                {
                    secPass.Dispose();
                }
            }
            else
            {
                return new EventLogSession(targetServer);
            }
        }

        private PrincipalContext CreatePrincipalContext(string domainOverride = null)
        {
            string targetDom = !string.IsNullOrEmpty(domainOverride) && !domainOverride.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                ? domainOverride
                : (!string.IsNullOrEmpty(_customDomain) ? _customDomain : _domainName);

            if (_useCustomCredentials && !string.IsNullOrEmpty(_customUsername))
            {
                return new PrincipalContext(ContextType.Domain, targetDom, null, ContextOptions.Negotiate, _customUsername, _customPassword);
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

        private void SwitchDomainClick(object sender, EventArgs e)
        {
            string initialDom = !string.IsNullOrEmpty(_customDomain)
                ? _customDomain
                : (!string.IsNullOrEmpty(_savedDomain)
                    ? _savedDomain
                    : (!string.IsNullOrEmpty(_domainName) && !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase) ? _domainName : ""));

            string initialUser = !string.IsNullOrEmpty(_customUsername) ? _customUsername : _savedUsername;

            using (DomainCredentialsDialog dlg = new DomainCredentialsDialog(initialDom, initialUser, _isDarkMode))
            {
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    if (dlg.UseIntegratedAuth)
                    {
                        _useCustomCredentials = false;
                        _customDomain = null;
                        _customUsername = null;
                        _customPassword = null;
                        if (_authModeLabel != null)
                        {
                            _authModeLabel.Text = "[Integrated Auth]";
                            _authModeLabel.ForeColor = _isDarkMode ? Color.FromArgb(96, 165, 250) : Color.FromArgb(37, 99, 235);
                        }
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

                        // Save the last used domain and username (NEVER the password!)
                        SaveSettings(_customDomain, _customUsername);

                        if (_authModeLabel != null)
                        {
                            string displayUser = !string.IsNullOrEmpty(_customUsername) ? _customUsername : "Default";
                            _authModeLabel.Text = string.Format("[Auth: {0}\\{1}]", _customDomain, displayUser);
                            _authModeLabel.ForeColor = _isDarkMode ? Color.FromArgb(74, 222, 128) : Color.FromArgb(22, 163, 74);
                        }
                    }

                    // Once connected, start the search over with new credentials
                    StartRefreshAsync();
                }
            }
        }

        private void OpenGitHubClick(object sender, EventArgs e)
        {
            try
            {
                string target = string.IsNullOrEmpty(_savedGitHubRepo) ? "mkstewart88/AD-AccountLockoutHelper" : _savedGitHubRepo.Trim();
                if (!IsValidGitHubRepo(target))
                {
                    target = "mkstewart88/AD-AccountLockoutHelper";
                }
                string url = "https://github.com/" + target;
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Could not open GitHub repository in browser: " + ex.Message, "GitHub Link", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void PaintGitHubOctocat(object sender, PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Color ink = _isDarkMode ? Color.FromArgb(241, 245, 249) : Color.FromArgb(24, 23, 23);
            using (SolidBrush br = new SolidBrush(ink))
            using (GraphicsPath path = new GraphicsPath())
            {
                float cx = _btnGitHub.Width / 2f;
                float cy = _btnGitHub.Height / 2f;
                // Minimal GDI+ vector Octocat silhouette (head, ears, body, tail)
                path.AddEllipse(cx - 8.5f, cy - 8.5f, 17f, 17f);
                g.FillPath(br, path);

                Color cut = _btnGitHub.BackColor;
                using (SolidBrush cutBrush = new SolidBrush(cut))
                {
                    // Inner silhouette cut-out
                    PointF[] headCut = new PointF[]
                    {
                        new PointF(cx - 5.2f, cy + 7.5f),
                        new PointF(cx - 2.2f, cy + 4.8f),
                        new PointF(cx - 2.2f, cy + 2.8f),
                        new PointF(cx - 4.8f, cy + 1.8f),
                        new PointF(cx - 5.4f, cy - 0.6f),
                        new PointF(cx - 4.4f, cy - 2.8f),
                        new PointF(cx - 4.8f, cy - 5.3f),
                        new PointF(cx - 2.3f, cy - 4.1f),
                        new PointF(cx + 0.0f, cy - 4.4f),
                        new PointF(cx + 2.3f, cy - 4.1f),
                        new PointF(cx + 4.8f, cy - 5.3f),
                        new PointF(cx + 4.4f, cy - 2.8f),
                        new PointF(cx + 5.4f, cy - 0.6f),
                        new PointF(cx + 4.8f, cy + 1.8f),
                        new PointF(cx + 2.2f, cy + 2.8f),
                        new PointF(cx + 2.2f, cy + 4.8f),
                        new PointF(cx + 5.2f, cy + 7.5f)
                    };
                    g.FillPolygon(cutBrush, headCut);
                    // Side tail hint
                    using (Pen tailPen = new Pen(cut, 1.3f))
                    {
                        g.DrawCurve(tailPen, new PointF[]
                        {
                            new PointF(cx - 2.2f, cy + 4.6f),
                            new PointF(cx - 4.8f, cy + 4.8f),
                            new PointF(cx - 6.0f, cy + 3.2f)
                        });
                    }
                }
            }
        }

        private void UpdateHeaderUpdateButtonState(bool updateAvailable, string remoteVersion)
        {
            _updateAvailable = updateAvailable;
            _availableUpdateVersion = remoteVersion;
            if (_btnUpdate == null || _btnUpdate.IsDisposed) return;

            int desiredWidth;
            if (updateAvailable)
            {
                _btnUpdate.Text = "Update Available";
                desiredWidth = 138;
                if (_isDarkMode)
                {
                    _btnUpdate.BackColor = Color.FromArgb(120, 53, 15);
                    _btnUpdate.ForeColor = Color.FromArgb(254, 243, 199);
                    _btnUpdate.FlatAppearance.BorderColor = Color.FromArgb(217, 119, 6);
                }
                else
                {
                    _btnUpdate.BackColor = Color.FromArgb(254, 243, 199);
                    _btnUpdate.ForeColor = Color.FromArgb(146, 64, 14);
                    _btnUpdate.FlatAppearance.BorderColor = Color.FromArgb(245, 158, 11);
                }
                string verLabel = !string.IsNullOrEmpty(remoteVersion) ? ("v" + remoteVersion) : "new release";
                _toolTip.SetToolTip(_btnUpdate, string.Format("Update available ({0}). Click to view changelog and update.", verLabel));
            }
            else
            {
                _btnUpdate.Text = "v" + APP_VERSION;
                desiredWidth = 82;
                if (_isDarkMode)
                {
                    _btnUpdate.BackColor = Color.FromArgb(12, 74, 110);
                    _btnUpdate.ForeColor = Color.FromArgb(186, 230, 253);
                    _btnUpdate.FlatAppearance.BorderColor = Color.FromArgb(2, 132, 199);
                }
                else
                {
                    _btnUpdate.BackColor = Color.FromArgb(224, 242, 254);
                    _btnUpdate.ForeColor = Color.FromArgb(3, 105, 161);
                    _btnUpdate.FlatAppearance.BorderColor = Color.FromArgb(125, 211, 252);
                }
                _toolTip.SetToolTip(_btnUpdate, "Check GitHub for the latest release, view changelog, and update safely.");
            }

            if (_btnGitHub != null && !_btnGitHub.IsDisposed)
            {
                _btnUpdate.Size = new Size(desiredWidth, 34);
                _btnUpdate.Location = new Point(_btnGitHub.Left - 10 - desiredWidth, 16);
            }
        }

        private void StartStartupUpdateCheckAsync()
        {
            string repo = _savedGitHubRepo;
            if (!IsValidGitHubRepo(repo)) repo = "mkstewart88/AD-AccountLockoutHelper";
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)(3072 | 12288); }
                    catch
                    {
                        try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; } catch { }
                    }

                    string foundVer = null;
                    try
                    {
                        string apiUrl = string.Format("https://api.github.com/repos/{0}/releases/latest", repo);
                        using (WebClient wc = new WebClient())
                        {
                            wc.Encoding = Encoding.UTF8;
                            wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater/" + APP_VERSION);
                            wc.Headers.Add("Accept", "application/vnd.github+json");
                            string json = wc.DownloadString(apiUrl);
                            Dictionary<string, object> root = SimpleJsonParser.Parse(json) as Dictionary<string, object>;
                            if (root != null && root.ContainsKey("tag_name") && root["tag_name"] != null)
                            {
                                foundVer = root["tag_name"].ToString().Trim().TrimStart('v', 'V');
                            }
                        }
                    }
                    catch { }

                    if (string.IsNullOrEmpty(foundVer))
                    {
                        string[] branches = new string[] { "main", "master" };
                        for (int i = 0; i < branches.Length && string.IsNullOrEmpty(foundVer); i++)
                        {
                            try
                            {
                                string rawUrl = string.Format("https://raw.githubusercontent.com/{0}/{1}/VERSION", repo, branches[i]);
                                using (WebClient wc = new WebClient())
                                {
                                    wc.Encoding = Encoding.UTF8;
                                    wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater/" + APP_VERSION);
                                    string v = wc.DownloadString(rawUrl);
                                    if (!string.IsNullOrWhiteSpace(v)) foundVer = v.Trim().TrimStart('v', 'V');
                                }
                            }
                            catch { }
                        }
                    }

                    if (!string.IsNullOrEmpty(foundVer))
                    {
                        bool newer = UpdateDialog.CompareVersions(foundVer, APP_VERSION) > 0;
                        SafeBeginInvoke((Action)(() =>
                        {
                            UpdateHeaderUpdateButtonState(newer, foundVer);
                        }));
                    }
                }
                catch { }
            });
        }

        private void CheckForUpdatesClick(object sender, EventArgs e)
        {
            Action<bool, string> onChecked = delegate(bool isNewer, string remoteVer)
            {
                SafeBeginInvoke((Action)(() =>
                {
                    UpdateHeaderUpdateButtonState(isNewer, remoteVer);
                }));
            };
            using (UpdateDialog dlg = new UpdateDialog(APP_VERSION, _savedGitHubRepo, _isDarkMode, onChecked))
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
            if (_isRefreshing) return;
            _isRefreshing = true;
            _btnRefreshLockouts.Enabled = false;
            if (_btnQuickRefresh != null) _btnQuickRefresh.Enabled = false;
            _progressBar.Visible = true;
            _statusLabel.Text = "Discovering Active Directory Domain Controllers and active locked users...";

            bool useCustom = _useCustomCredentials;
            string customDomain = _customDomain;
            string customUser = _customUsername;
            string customPass = _customPassword;
            int windowDays = _scanWindowDays;
            int scanSeq = Interlocked.Increment(ref _scanLoadSeq);
            lock (_ptrCacheLock) { _ptrCache.Clear(); }

            ThreadPool.QueueUserWorkItem(state =>
            {
                List<string> dcs = new List<string>();
                List<UserRecord> lockedUsers = new List<UserRecord>();
                List<UserRecord> historicalUsers = new List<UserRecord>();
                Dictionary<string, bool> disabledAccountCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                List<string> eventLogErrors = new List<string>();
                string domainName = "Unknown";
                string pdcName = null;
                DomainPolicyInfo domainPolicy = null;
                string errorMsg = null;
                string ldapTarget = null;

                try
                {
                    // 1. Discover Domain Controllers & PDC Emulator (supports custom domain or local joined domain)
                    if (useCustom && !string.IsNullOrEmpty(customDomain))
                    {
                        domainName = customDomain;
                        try
                        {
                            DirectoryContext dirCtx;
                            if (!string.IsNullOrEmpty(customUser))
                            {
                                dirCtx = new DirectoryContext(DirectoryContextType.Domain, customDomain, customUser, customPass);
                            }
                            else
                            {
                                dirCtx = new DirectoryContext(DirectoryContextType.Domain, customDomain);
                            }
                            using (Domain customDomainObj = Domain.GetDomain(dirCtx))
                            {
                                domainName = customDomainObj.Name;
                                try
                                {
                                    using (DomainController pdc = customDomainObj.PdcRoleOwner)
                                    {
                                        if (pdc != null) pdcName = pdc.Name;
                                    }
                                }
                                catch { }
                                foreach (DomainController dc in customDomainObj.DomainControllers)
                                {
                                    using (dc)
                                    {
                                        if (!dcs.Exists(existing => string.Equals(existing, dc.Name, StringComparison.OrdinalIgnoreCase)))
                                            dcs.Add(dc.Name);
                                    }
                                }
                            }
                        }
                        catch
                        {
                            // Fallback for non-domain PCs when a specific DC hostname is given and DNS SRV lookup fails
                            try
                            {
                                using (DirectoryEntry rootDse = GetDirectoryEntryFromPath("LDAP://" + customDomain + "/RootDSE"))
                                {
                                    if (rootDse.Properties["dnsHostName"] != null && rootDse.Properties["dnsHostName"].Count > 0)
                                    {
                                        string dcHost = rootDse.Properties["dnsHostName"][0].ToString();
                                        if (!string.IsNullOrEmpty(dcHost)) dcs.Add(dcHost);
                                    }
                                    if (rootDse.Properties["defaultNamingContext"] != null && rootDse.Properties["defaultNamingContext"].Count > 0)
                                    {
                                        string nc = rootDse.Properties["defaultNamingContext"][0].ToString();
                                        if (nc.IndexOf("DC=", StringComparison.OrdinalIgnoreCase) >= 0)
                                        {
                                            List<string> dcParts = new List<string>();
                                            string[] segments = nc.Split(',');
                                            for (int i = 0; i < segments.Length; i++)
                                            {
                                                if (segments[i].StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                                                    dcParts.Add(segments[i].Substring(3));
                                            }
                                            if (dcParts.Count > 0) domainName = string.Join(".", dcParts.ToArray());
                                        }
                                    }
                                }
                            }
                            catch { }

                            if (dcs.Count == 0)
                            {
                                try
                                {
                                    IPHostEntry hostEntry = Dns.GetHostEntry(customDomain);
                                    if (hostEntry != null && !string.IsNullOrEmpty(hostEntry.HostName))
                                    {
                                        dcs.Add(hostEntry.HostName);
                                    }
                                    else
                                    {
                                        dcs.Add(customDomain);
                                    }
                                }
                                catch
                                {
                                    dcs.Add(customDomain);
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
                                try
                                {
                                    using (DomainController pdc = currentDomain.PdcRoleOwner)
                                    {
                                        if (pdc != null) pdcName = pdc.Name;
                                    }
                                }
                                catch { }
                                foreach (DomainController dc in currentDomain.DomainControllers)
                                {
                                    using (dc)
                                    {
                                        if (!dcs.Exists(existing => string.Equals(existing, dc.Name, StringComparison.OrdinalIgnoreCase)))
                                            dcs.Add(dc.Name);
                                    }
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

                    // Order PDC Emulator first so authoritative lockouts/unlocks are scanned first
                    if (!string.IsNullOrEmpty(pdcName))
                    {
                        int pdcIdx = dcs.FindIndex(d => string.Equals(d, pdcName, StringComparison.OrdinalIgnoreCase));
                        if (pdcIdx > 0)
                        {
                            string pdcEntry = dcs[pdcIdx];
                            dcs.RemoveAt(pdcIdx);
                            dcs.Insert(0, pdcEntry);
                        }
                        else if (pdcIdx < 0)
                        {
                            dcs.Insert(0, pdcName);
                        }
                    }

                    if (dcs.Count == 0)
                    {
                        errorMsg = "No Active Directory Domain Controllers could be contacted. Verify network, VPN, or credentials.";
                    }
                    else
                    {
                        // Pre-map discovered Domain Controller IPs in PTR cache to avoid slow reverse DNS lookups
                        RunBoundedParallel(dcs, 4, delegate(string dcHost)
                        {
                            try
                            {
                                IPAddress[] addrs = Dns.GetHostAddresses(dcHost);
                                if (addrs != null)
                                {
                                    lock (_ptrCacheLock)
                                    {
                                        for (int ai = 0; ai < addrs.Length; ai++)
                                        {
                                            string ipKey = addrs[ai].ToString();
                                            if (!_ptrCache.ContainsKey(ipKey))
                                                _ptrCache[ipKey] = dcHost;
                                        }
                                    }
                                }
                            }
                            catch { }
                        });

                        // Prefer PDC Emulator for authoritative lockoutTime / badPwdCount / badPasswordTime reads
                        ldapTarget = !string.IsNullOrEmpty(pdcName) ? pdcName : (!string.IsNullOrEmpty(domainName) && !domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase) ? domainName : dcs[0]);

                        // Fetch Domain Lockout & Password Policy (single LDAP read on domain root)
                        domainPolicy = FetchDomainPolicy(ldapTarget);

                        // 2. Query Currently Locked Accounts via LDAP
                        // CRITICAL: Check IsAccountLocked so accounts whose lockout duration expired are NOT marked as currently locked!
                        try
                        {
                            using (DirectoryEntry root = CreateLdapRootEntry(ldapTarget))
                            using (DirectorySearcher searcher = new DirectorySearcher(root))
                            {
                                searcher.Filter = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lockoutTime>=1))";
                                searcher.PageSize = 500;
                                searcher.ReferralChasing = ReferralChasingOption.None;
                                searcher.PropertiesToLoad.AddRange(new string[] {
                                    "samaccountname", "displayname", "userprincipalname", "mail",
                                    "department", "title", "useraccountcontrol", "badpwdcount",
                                    "badpasswordtime", "pwdlastset", "lockouttime",
                                    "lastlogontimestamp", "accountexpires", "memberof",
                                    "msds-resultantpso", "msds-userpasswordexpirytimecomputed"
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
                                        if (isDisabled) continue; // Safety check: skip disabled accounts!

                                        int badPwd = res.Properties["badpwdcount"].Count > 0 ? Convert.ToInt32(res.Properties["badpwdcount"][0]) : 0;

                                        if (!string.IsNullOrEmpty(sam))
                                        {
                                            disabledAccountCache[sam] = false;

                                            // CRITICAL: ADSI check to verify if the account is ACTUALLY locked right now
                                            bool isActivelyLocked = false;
                                            try
                                            {
                                                using (DirectoryEntry de = GetDirectoryEntryFromPath(res.Path))
                                                {
                                                    object lockedObj = de.InvokeGet("IsAccountLocked");
                                                    if (lockedObj is bool) isActivelyLocked = (bool)lockedObj;
                                                }
                                            }
                                            catch
                                            {
                                                try
                                                {
                                                    using (PrincipalContext pctx = CreatePrincipalContext(ldapTarget))
                                                    using (UserPrincipal up = UserPrincipal.FindByIdentity(pctx, sam))
                                                    {
                                                        if (up != null) isActivelyLocked = up.IsAccountLockedOut();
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
                                            if (res.Properties.Contains("msds-userpasswordexpirytimecomputed") && res.Properties["msds-userpasswordexpirytimecomputed"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(res.Properties["msds-userpasswordexpirytimecomputed"][0]);
                                                if (ft > 0 && ft != 9223372036854775807L && ft != 0x7FFFFFFFFFFFFFFFL)
                                                {
                                                    try { uRec.PasswordExpires = DateTime.FromFileTime(ft); } catch { }
                                                }
                                            }
                                            if (res.Properties.Contains("badpasswordtime") && res.Properties["badpasswordtime"].Count > 0)
                                            {
                                                long ft = GetInt64FromLargeInt(res.Properties["badpasswordtime"][0]);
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
                            errorMsg = "LDAP query error: " + ex.Message;
                            Debug.WriteLine(errorMsg);
                        }

                        // 3. Scan Event 4740 (Account Lockout) and 4767 (Unlock) across DCs in bounded parallel (max 4), NEWEST FIRST
                        Dictionary<string, List<LockoutEventItem>> eventMap = new Dictionary<string, List<LockoutEventItem>>(StringComparer.OrdinalIgnoreCase);
                        object eventMapLock = new object();
                        object errLock = new object();
                        long windowMs = (long)windowDays * 86400000L;
                        string query = string.Format("*[System[((EventID=4740 or EventID=4767)) and TimeCreated[timediff(@SystemTime) <= {0}]]]", windowMs);
                        int completedDcs = 0;
                        int totalDcs = dcs.Count;

                        RunBoundedParallel(dcs, 4, delegate(string dc)
                        {
                            if (this.IsDisposed || scanSeq != _scanLoadSeq) return;
                            try
                            {
                                EventLogQuery elq = new EventLogQuery("Security", PathType.LogName, query);
                                elq.ReverseDirection = true;
                                using (EventLogSession elSession = CreateEventLogSession(dc, domainName))
                                {
                                    elq.Session = elSession;
                                    Stopwatch dcSw = Stopwatch.StartNew();

                                    using (EventLogReader reader = new EventLogReader(elq))
                                    {
                                        EventRecord record;
                                        int count = 0;
                                        while (count < 800 && (record = reader.ReadEvent(TimeSpan.FromSeconds(3))) != null)
                                        {
                                            using (record)
                                            {
                                                if (dcSw.ElapsedMilliseconds > 15000) break;
                                                count++;
                                                int eventId = record.Id;
                                                string rawUser = null;
                                                string caller = null;
                                                string unlockedBy = null;

                                                if (eventId == 4767)
                                                {
                                                    // Event 4767: Prop 0 TargetUserName, Prop 1 TargetDomainName, Prop 4 SubjectUserName, Prop 5 SubjectDomainName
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
                                                    // Event 4740: Prop 0 TargetUserName, Prop 1 TargetDomainName (Caller Computer Name)
                                                    if (record.Properties.Count > 0 && record.Properties[0].Value != null)
                                                        rawUser = record.Properties[0].Value.ToString();
                                                    if (record.Properties.Count > 1 && record.Properties[1].Value != null)
                                                        caller = record.Properties[1].Value.ToString();
                                                }

                                                if (!string.IsNullOrEmpty(rawUser))
                                                {
                                                    string cleanUser = NormalizeAccount(rawUser);
                                                    if (string.IsNullOrEmpty(cleanUser) ||
                                                        string.Equals(cleanUser, "SYSTEM", StringComparison.OrdinalIgnoreCase) ||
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
                                lock (errLock)
                                {
                                    eventLogErrors.Add(dc + ": " + ex.Message);
                                }
                                Debug.WriteLine("DC Event log error on " + dc + ": " + ex.Message);
                            }
                            finally
                            {
                                int done = Interlocked.Increment(ref completedDcs);
                                SafeBeginInvoke((Action)(() =>
                                {
                                    if (scanSeq == _scanLoadSeq && _isRefreshing)
                                    {
                                        _statusLabel.Text = string.Format("Scanning Security logs: {0} ({1}/{2} DCs, {3}d window)...", dc, done, totalDcs, windowDays);
                                    }
                                }));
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

                        // Build historical list (users who had 4740/4767 events but are not currently locked)
                        // Batch LDAP attribute lookups in chunks of 25 (OR-query) to avoid N+1 round-trips
                        Dictionary<string, HistoricalAdInfo> histAdMap = new Dictionary<string, HistoricalAdInfo>(StringComparer.OrdinalIgnoreCase);
                        List<string> toLookup = new List<string>();
                        foreach (var kvp in eventMap)
                        {
                            string sam = kvp.Key;
                            if (currentSet.Contains(sam)) continue;
                            if (!disabledAccountCache.ContainsKey(sam))
                            {
                                toLookup.Add(sam);
                            }
                        }

                        string[] histProps = new string[] {
                            "samaccountname", "displayname", "useraccountcontrol", "mail", "department", "title",
                            "userprincipalname", "pwdlastset", "badpwdcount", "badpasswordtime",
                            "lastlogontimestamp", "accountexpires", "memberof",
                            "msds-resultantpso", "msds-userpasswordexpirytimecomputed"
                        };

                        const int batchSize = 25;
                        for (int bStart = 0; bStart < toLookup.Count; bStart += batchSize)
                        {
                            int bCount = Math.Min(batchSize, toLookup.Count - bStart);
                            StringBuilder orFilter = new StringBuilder();
                            orFilter.Append("(&(objectCategory=person)(objectClass=user)(|");
                            for (int bi = 0; bi < bCount; bi++)
                            {
                                orFilter.Append("(samaccountname=");
                                orFilter.Append(EscapeLdapFilter(toLookup[bStart + bi]));
                                orFilter.Append(")");
                            }
                            orFilter.Append("))");

                            bool batchSucceeded = false;
                            try
                            {
                                using (DirectoryEntry root = CreateLdapRootEntry(ldapTarget))
                                using (DirectorySearcher searcher = new DirectorySearcher(root))
                                {
                                    searcher.Filter = orFilter.ToString();
                                    searcher.PageSize = 50;
                                    searcher.ReferralChasing = ReferralChasingOption.None;
                                    searcher.PropertiesToLoad.AddRange(histProps);
                                    using (SearchResultCollection batchResults = searcher.FindAll())
                                    {
                                        foreach (SearchResult sr in batchResults)
                                        {
                                            string foundSam = (sr.Properties.Contains("samaccountname") && sr.Properties["samaccountname"].Count > 0)
                                                ? sr.Properties["samaccountname"][0].ToString()
                                                : null;
                                            if (!string.IsNullOrEmpty(foundSam))
                                            {
                                                HistoricalAdInfo info = ExtractHistoricalAdInfo(sr, foundSam);
                                                histAdMap[foundSam] = info;
                                                disabledAccountCache[foundSam] = info.IsDisabled;
                                            }
                                        }
                                    }
                                }
                                batchSucceeded = true;
                            }
                            catch { }

                            if (!batchSucceeded)
                            {
                                for (int bi = 0; bi < bCount; bi++)
                                {
                                    string singleSam = toLookup[bStart + bi];
                                    try
                                    {
                                        using (DirectoryEntry root = CreateLdapRootEntry(ldapTarget))
                                        using (DirectorySearcher searcher = new DirectorySearcher(root))
                                        {
                                            searcher.Filter = string.Format("(&(objectCategory=person)(objectClass=user)(samaccountname={0}))", EscapeLdapFilter(singleSam));
                                            searcher.ReferralChasing = ReferralChasingOption.None;
                                            searcher.PropertiesToLoad.AddRange(histProps);
                                            SearchResult sr = searcher.FindOne();
                                            if (sr != null)
                                            {
                                                HistoricalAdInfo info = ExtractHistoricalAdInfo(sr, singleSam);
                                                histAdMap[singleSam] = info;
                                                disabledAccountCache[singleSam] = info.IsDisabled;
                                            }
                                            else
                                            {
                                                disabledAccountCache[singleSam] = false;
                                            }
                                        }
                                    }
                                    catch
                                    {
                                        disabledAccountCache[singleSam] = false;
                                    }
                                }
                            }
                            else
                            {
                                for (int bi = 0; bi < bCount; bi++)
                                {
                                    string s = toLookup[bStart + bi];
                                    if (!disabledAccountCache.ContainsKey(s))
                                        disabledAccountCache[s] = false;
                                }
                            }
                        }

                        // CRITICAL: Filter out accounts that are currently disabled in Active Directory!
                        foreach (var kvp in eventMap)
                        {
                            string sam = kvp.Key;
                            if (currentSet.Contains(sam)) continue;

                            bool isDisabled = disabledAccountCache.ContainsKey(sam) && disabledAccountCache[sam];
                            if (isDisabled) continue; // SKIP DISABLED USERS FROM HISTORICAL LIST!

                            HistoricalAdInfo info = null;
                            histAdMap.TryGetValue(sam, out info);

                            LockoutEventItem histLock = kvp.Value.Find(e => !string.IsNullOrEmpty(e.CallerComputer));
                            string histCaller = histLock != null ? histLock.CallerComputer : (kvp.Value.Count > 0 ? (kvp.Value[0].CallerComputer ?? "") : "");
                            string histDC = histLock != null ? histLock.DomainController : (kvp.Value.Count > 0 ? kvp.Value[0].DomainController : "");

                            historicalUsers.Add(new UserRecord
                            {
                                SamAccountName = sam,
                                DisplayName = info != null ? info.DisplayName : sam,
                                UserPrincipalName = info != null ? info.UserPrincipalName : sam,
                                EmailAddress = info != null ? info.EmailAddress : "",
                                Department = info != null ? info.Department : "",
                                Title = info != null ? info.Title : "",
                                Enabled = true,
                                IsCurrentlyLocked = false,
                                BadPasswordCount = info != null ? info.BadPasswordCount : 0,
                                PasswordLastSet = info != null ? info.PasswordLastSet : null,
                                PasswordExpires = info != null ? info.PasswordExpires : null,
                                LastBadPasswordAttempt = info != null ? info.LastBadPasswordAttempt : null,
                                LastLogonTimestamp = info != null ? info.LastLogonTimestamp : null,
                                AccountExpires = info != null ? info.AccountExpires : null,
                                MustChangePasswordAtNextLogon = info != null && info.MustChangePasswordAtNextLogon,
                                PasswordNeverExpires = info != null && info.PasswordNeverExpires,
                                MemberOfGroups = info != null ? info.MemberOfGroups : new List<string>(),
                                ResultantPSO = info != null ? info.ResultantPSO : null,
                                Events = kvp.Value,
                                EventCount = kvp.Value.Count,
                                LatestEventTime = kvp.Value.Count > 0 ? (DateTime?)kvp.Value[0].TimeCreated : null,
                                LatestCaller = histCaller,
                                LatestDC = histDC
                            });
                        }

                        // Enforce: ONLY include historical users that have > 0 recent lockout/unlock events!
                        historicalUsers.RemoveAll(u => u.Events == null || u.Events.Count == 0);
                        historicalUsers.Sort((a, b) => Nullable.Compare(b.LatestEventTime, a.LatestEventTime));
                    }
                }
                catch (Exception ex)
                {
                    errorMsg = ex.Message;
                }

                // Update UI on main thread
                SafeBeginInvoke((Action)(() =>
                {
                    _isRefreshing = false;
                    _btnRefreshLockouts.Enabled = true;
                    if (_btnQuickRefresh != null) _btnQuickRefresh.Enabled = true;
                    _progressBar.Visible = false;
                    _discoveredDCs = dcs;
                    _domainName = domainName;
                    _pdcName = pdcName;
                    _domainPolicy = domainPolicy;

                    string pdcSuffix = !string.IsNullOrEmpty(pdcName) ? (", PDC: " + pdcName) : "";
                    _domainInfoLabel.Text = string.Format("Domain: {0} ({1} DCs{2})", domainName, dcs.Count, pdcSuffix);

                    if (errorMsg != null && dcs.Count == 0)
                    {
                        _statusLabel.Text = "Notice: " + errorMsg + " (No domain controllers could be contacted)";
                        DialogResult promptChoice = MessageBox.Show(
                            "Could not contact an Active Directory Domain Controller for the local computer.\r\n\r\n" +
                            "If this machine is not domain-joined or is running on a remote/home network, you can switch domains and specify custom credentials.\r\n\r\n" +
                            "Would you like to specify a target domain and credentials now?",
                            "Domain Connection Notice",
                            MessageBoxButtons.YesNo,
                            MessageBoxIcon.Question);

                        if (promptChoice == DialogResult.Yes)
                        {
                            SwitchDomainClick(null, null);
                        }
                        return;
                    }

                    _currentLockedUsers = lockedUsers;
                    _historicalUsers = historicalUsers;
                    PopulateAccountLists(null);

                    if (eventLogErrors.Count > 0 && dcs.Count > 0 && eventLogErrors.Count == dcs.Count)
                    {
                        _statusLabel.Text = string.Format("Scan finished with Event Log warning (0/{0} DCs readable: {1}). Locked: {2} | Historical: {3} ({4}d window).",
                            dcs.Count, eventLogErrors[0], lockedUsers.Count, historicalUsers.Count, windowDays);
                    }
                    else if (eventLogErrors.Count > 0)
                    {
                        _statusLabel.Text = string.Format("Scan complete ({0} DC event log warning(s)). Locked: {1} | Historical: {2} ({3}d window).",
                            eventLogErrors.Count, lockedUsers.Count, historicalUsers.Count, windowDays);
                    }
                    else if (!string.IsNullOrEmpty(errorMsg))
                    {
                        _statusLabel.Text = string.Format("Scan complete with notice: {0} | Locked: {1} | Historical: {2} ({3}d window).",
                            errorMsg, lockedUsers.Count, historicalUsers.Count, windowDays);
                    }
                    else
                    {
                        _statusLabel.Text = string.Format("Scan complete ({0}d window). Currently locked: {1} active users | Historically locked: {2} active users.",
                            windowDays, lockedUsers.Count, historicalUsers.Count);
                    }
                }));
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

        private void PopulateAccountLists(UserRecord selectUser)
        {
            string filterLower = (_txtAccountFilter != null && !string.IsNullOrEmpty(_txtAccountFilter.Text))
                ? _txtAccountFilter.Text.Trim().ToLowerInvariant()
                : "";

            _suppressAccountSelection = true;
            try
            {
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
            }
            finally
            {
                _suppressAccountSelection = false;
            }

            if (_countsLabel != null)
            {
                if (!string.IsNullOrEmpty(filterLower))
                {
                    _countsLabel.Text = string.Format("Locked: {0}/{1}  |  Historical: {2}/{3}",
                        _lstCurrentAccounts.Items.Count, _currentLockedUsers.Count,
                        _lstHistoricalAccounts.Items.Count, _historicalUsers.Count);
                }
                else
                {
                    _countsLabel.Text = string.Format("Locked: {0}  |  Historical: {1}",
                        _currentLockedUsers.Count, _historicalUsers.Count);
                }
            }

            if (selectUser != null)
            {
                int curIdx = _lstCurrentAccounts.Items.IndexOf(selectUser);
                if (curIdx >= 0)
                {
                    _lstCurrentAccounts.SelectedIndex = curIdx;
                    return;
                }
                int histIdx = _lstHistoricalAccounts.Items.IndexOf(selectUser);
                if (histIdx >= 0)
                {
                    _lstHistoricalAccounts.SelectedIndex = histIdx;
                    return;
                }
            }

            if (_lstCurrentAccounts.Items.Count > 0)
            {
                _lstCurrentAccounts.SelectedIndex = 0;
            }
            else if (_lstHistoricalAccounts.Items.Count > 0 && !string.IsNullOrEmpty(filterLower))
            {
                _lstHistoricalAccounts.SelectedIndex = 0;
            }
            else
            {
                _selectedUser = null;
                _selectedComputer = null;
                _selectedSession = null;
                _btnUnlock.Enabled = false;
                _btnResetPassword.Enabled = false;
                _btnRebootComputer.Enabled = false;
                _btnLogoffUser.Enabled = false;
                _lstCallerComputers.Items.Clear();
                _lstNotableIPs.Items.Clear();
                _lvSessions.Items.Clear();
                if (!string.IsNullOrEmpty(filterLower))
                {
                    _rtbAccountDetails.Text = string.Format("No accounts match filter '{0}'. Clear the filter to view all discovered accounts.", _txtAccountFilter.Text.Trim());
                }
                else
                {
                    _rtbAccountDetails.Text = _historicalUsers.Count > 0
                        ? "No accounts are currently locked out. Select a user in 'Previously Locked Out' to investigate historical lockouts."
                        : "No currently locked or recent historical lockout accounts found.";
                }
                _rtbComputerDetails.Text = "Select an account, then choose a caller computer or notable IP to inspect its Active Directory record and network status.";
            }
        }

        // -------------------------------------------------------------
        // USER SELECTION & POPULATE CALLER COMPUTERS
        // -------------------------------------------------------------
        private void AccountSelectionChanged(object sender, EventArgs e)
        {
            if (_suppressAccountSelection) return;
            ListBox lst = sender as ListBox;
            if (lst == null || lst.SelectedItem == null) return;

            // Deselect the other list box so only one account is highlighted at a time
            _suppressAccountSelection = true;
            try
            {
                if (lst == _lstCurrentAccounts && _lstHistoricalAccounts.SelectedItem != null)
                {
                    _lstHistoricalAccounts.ClearSelected();
                }
                else if (lst == _lstHistoricalAccounts && _lstCurrentAccounts.SelectedItem != null)
                {
                    _lstCurrentAccounts.ClearSelected();
                }
            }
            finally
            {
                _suppressAccountSelection = false;
            }

            _selectedUser = lst.SelectedItem as UserRecord;
            if (_selectedUser == null) return;

            _btnUnlock.Enabled = _selectedUser.IsCurrentlyLocked;
            _btnResetPassword.Enabled = true;

            // Clear old session & computer details
            _selectedComputer = null;
            _selectedSession = null;
            _lvSessions.Items.Clear();
            _btnLogoffUser.Enabled = false;
            _btnLogoffUser.Text = "LOG OFF USER SESSION";
            _btnRebootComputer.Enabled = false;

            // 1. Initial render with existing/cached data
            PopulateCallerComputersAndRender(_selectedUser, false);

            // 2. Asynchronously fetch deep targeted forensics (4625, 4771, 4624, 4740, 4776, 4767, 4724) for this user
            UserRecord targetForForensics = _selectedUser;
            string domSnapshot = _domainName;
            List<string> dcsSnapshot = new List<string>(_discoveredDCs);
            int windowDaysSnapshot = _scanWindowDays;
            int querySeq = Interlocked.Increment(ref _forensicsQuerySeq);
            ThreadPool.QueueUserWorkItem(state =>
            {
                FetchTargetedForensicEvents(targetForForensics, domSnapshot, dcsSnapshot, windowDaysSnapshot, querySeq);
            });
        }

        private void RefreshAccountListItemText(UserRecord user)
        {
            if (user == null) return;
            _suppressAccountSelection = true;
            try
            {
                int curIdx = _lstCurrentAccounts.Items.IndexOf(user);
                if (curIdx >= 0)
                {
                    bool wasSel = (_lstCurrentAccounts.SelectedIndex == curIdx);
                    _lstCurrentAccounts.Items[curIdx] = user;
                    if (wasSel) _lstCurrentAccounts.SelectedIndex = curIdx;
                    return;
                }
                int histIdx = _lstHistoricalAccounts.Items.IndexOf(user);
                if (histIdx >= 0)
                {
                    bool wasSel = (_lstHistoricalAccounts.SelectedIndex == histIdx);
                    _lstHistoricalAccounts.Items[histIdx] = user;
                    if (wasSel) _lstHistoricalAccounts.SelectedIndex = histIdx;
                }
            }
            finally
            {
                _suppressAccountSelection = false;
            }
        }

        private void PopulateCallerComputersAndRender(UserRecord user, bool preserveComputerSelection)
        {
            if (user == null) return;

            string prevComputer = null;
            bool prevWasNotableIp = false;
            if (preserveComputerSelection)
            {
                CallerComputerItem prevCompItem = _lstCallerComputers.SelectedItem as CallerComputerItem;
                CallerComputerItem prevIpItem = _lstNotableIPs.SelectedItem as CallerComputerItem;
                if (prevCompItem != null) { prevComputer = prevCompItem.ComputerName; prevWasNotableIp = false; }
                else if (prevIpItem != null) { prevComputer = prevIpItem.ComputerName; prevWasNotableIp = true; }
            }

            // 1. Populate Caller Computers (Strictly Workstations / Servers) - built strictly from Events to avoid double counting
            Dictionary<string, CallerComputerItem> callerMap = new Dictionary<string, CallerComputerItem>(StringComparer.OrdinalIgnoreCase);

            foreach (var evt in user.Events)
            {
                string target = !string.IsNullOrEmpty(evt.CallerComputer) ? evt.CallerComputer : null;
                if (!string.IsNullOrEmpty(target) && !IsIpAddress(target))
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

            if (callerMap.Count == 0 && !string.IsNullOrEmpty(user.LatestCaller) && !IsIpAddress(user.LatestCaller))
            {
                callerMap[user.LatestCaller] = new CallerComputerItem
                {
                    ComputerName = user.LatestCaller,
                    EventCount = 1,
                    LatestEvent = user.LatestEventTime
                };
            }

            _suppressComputerSelection = true;
            try
            {
                _lstCallerComputers.BeginUpdate();
                _lstCallerComputers.Items.Clear();
                foreach (var item in callerMap.Values)
                {
                    _lstCallerComputers.Items.Add(item);
                }
                _lstCallerComputers.EndUpdate();
            }
            finally
            {
                _suppressComputerSelection = false;
            }

            // 2. Populate Notable Client IPs (Strictly Event Log Source IPs)
            Dictionary<string, CallerComputerItem> ipMap = new Dictionary<string, CallerComputerItem>(StringComparer.OrdinalIgnoreCase);

            foreach (var evt in user.Events)
            {
                string ipTarget = !string.IsNullOrEmpty(evt.SourceIp) ? evt.SourceIp : null;
                if (string.IsNullOrEmpty(ipTarget) && !string.IsNullOrEmpty(evt.CallerComputer) && IsIpAddress(evt.CallerComputer))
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

            List<CallerComputerItem> ipItems = new List<CallerComputerItem>(ipMap.Values);
            _suppressComputerSelection = true;
            try
            {
                _lstNotableIPs.BeginUpdate();
                _lstNotableIPs.Items.Clear();
                foreach (var item in ipItems)
                {
                    _lstNotableIPs.Items.Add(item);
                }
                _lstNotableIPs.EndUpdate();
            }
            finally
            {
                _suppressComputerSelection = false;
            }

            // Snapshot data for background Reverse DNS resolution (no cross-thread mutation of UI collections/maps)
            string currentSam = user.SamAccountName;
            List<string> callerKeysSnapshot = new List<string>(callerMap.Keys);
            List<string> ipAddressesSnapshot = new List<string>();
            foreach (var ipItem in ipItems) ipAddressesSnapshot.Add(ipItem.ComputerName);
            int renderSeq = Interlocked.Increment(ref _callerRenderSeq);

            if (ipAddressesSnapshot.Count > 0)
            {
                ThreadPool.QueueUserWorkItem(state =>
                {
                    Dictionary<string, string> resolvedByIp = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    object resolvedLock = new object();

                    RunBoundedParallel(ipAddressesSnapshot, 4, delegate(string ipStr)
                    {
                        string resolved = ResolvePtrWithTimeout(ipStr, 700);
                        lock (resolvedLock)
                        {
                            resolvedByIp[ipStr] = resolved;
                        }
                    });

                    SafeBeginInvoke((Action)(() =>
                    {
                        // Verify the same user and render pass are still active
                        if (_selectedUser == null || !string.Equals(_selectedUser.SamAccountName, currentSam, StringComparison.OrdinalIgnoreCase))
                            return;
                        if (renderSeq != _callerRenderSeq)
                            return;

                        List<CallerComputerItem> filteredIpItems = new List<CallerComputerItem>();
                        HashSet<string> seenResolvedShortHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        bool callerMapUpdated = false;

                        foreach (var item in ipItems)
                        {
                            string resolvedHost = null;
                            resolvedByIp.TryGetValue(item.ComputerName, out resolvedHost);
                            if (!string.IsNullOrEmpty(resolvedHost))
                            {
                                item.ResolvedHostname = resolvedHost;
                            }

                            bool skip = false;
                            if (!string.IsNullOrEmpty(resolvedHost) && !resolvedHost.StartsWith("("))
                            {
                                string shortHost = resolvedHost.Contains(".") ? resolvedHost.Split('.')[0] : resolvedHost;

                                CallerComputerItem matchingCaller = null;
                                foreach (string cKey in callerKeysSnapshot)
                                {
                                    string cShort = cKey.Contains(".") ? cKey.Split('.')[0] : cKey;
                                    if (string.Equals(shortHost, cShort, StringComparison.OrdinalIgnoreCase))
                                    {
                                        callerMap.TryGetValue(cKey, out matchingCaller);
                                        break;
                                    }
                                }

                                if (matchingCaller != null)
                                {
                                    skip = true;
                                    if (!matchingCaller.AssociatedIPs.Contains(item.ComputerName))
                                    {
                                        matchingCaller.AssociatedIPs.Add(item.ComputerName);
                                        matchingCaller.EventCount += item.EventCount;
                                        if (item.LatestEvent.HasValue && (!matchingCaller.LatestEvent.HasValue || item.LatestEvent > matchingCaller.LatestEvent))
                                        {
                                            matchingCaller.LatestEvent = item.LatestEvent;
                                        }
                                        callerMapUpdated = true;
                                    }
                                }
                                else if (seenResolvedShortHosts.Contains(shortHost))
                                {
                                    skip = true;
                                }
                                else
                                {
                                    seenResolvedShortHosts.Add(shortHost);
                                }
                            }

                            if (!skip)
                            {
                                filteredIpItems.Add(item);
                            }
                        }

                        _suppressComputerSelection = true;
                        try
                        {
                            if (callerMapUpdated)
                            {
                                CallerComputerItem selComp = _lstCallerComputers.SelectedItem as CallerComputerItem;
                                string selCompName = selComp != null ? selComp.ComputerName : null;
                                _lstCallerComputers.BeginUpdate();
                                _lstCallerComputers.Items.Clear();
                                int restoreIdx = -1;
                                int idx = 0;
                                foreach (var cItem in callerMap.Values)
                                {
                                    _lstCallerComputers.Items.Add(cItem);
                                    if (selCompName != null && string.Equals(cItem.ComputerName, selCompName, StringComparison.OrdinalIgnoreCase))
                                        restoreIdx = idx;
                                    idx++;
                                }
                                _lstCallerComputers.EndUpdate();
                                if (restoreIdx >= 0) _lstCallerComputers.SelectedIndex = restoreIdx;
                            }

                            CallerComputerItem selIp = _lstNotableIPs.SelectedItem as CallerComputerItem;
                            string selIpName = selIp != null ? selIp.ComputerName : null;
                            _lstNotableIPs.BeginUpdate();
                            _lstNotableIPs.Items.Clear();
                            int restoreIpIdx = -1;
                            int ipIdx = 0;
                            foreach (var item in filteredIpItems)
                            {
                                _lstNotableIPs.Items.Add(item);
                                if (selIpName != null && string.Equals(item.ComputerName, selIpName, StringComparison.OrdinalIgnoreCase))
                                    restoreIpIdx = ipIdx;
                                ipIdx++;
                            }
                            _lstNotableIPs.EndUpdate();
                            if (restoreIpIdx >= 0) _lstNotableIPs.SelectedIndex = restoreIpIdx;
                        }
                        finally
                        {
                            _suppressComputerSelection = false;
                        }

                        if (_lstNotableIPs.Items.Count > 0 && _lstCallerComputers.Items.Count == 0 && _lstNotableIPs.SelectedIndex == -1)
                        {
                            _lstNotableIPs.SelectedIndex = 0;
                        }
                    }));
                });
            }

            // Restore or auto-select computer / IP
            bool restored = false;
            if (preserveComputerSelection && !string.IsNullOrEmpty(prevComputer))
            {
                _suppressComputerSelection = true;
                try
                {
                    ListBox targetList = prevWasNotableIp ? _lstNotableIPs : _lstCallerComputers;
                    for (int i = 0; i < targetList.Items.Count; i++)
                    {
                        CallerComputerItem ci = targetList.Items[i] as CallerComputerItem;
                        if (ci != null && string.Equals(ci.ComputerName, prevComputer, StringComparison.OrdinalIgnoreCase))
                        {
                            targetList.SelectedIndex = i;
                            restored = true;
                            break;
                        }
                    }
                }
                finally
                {
                    _suppressComputerSelection = false;
                }
            }

            if (!restored)
            {
                if (_lstCallerComputers.Items.Count > 0)
                {
                    _lstCallerComputers.SelectedIndex = 0;
                }
                else if (_lstNotableIPs.Items.Count > 0)
                {
                    _lstNotableIPs.SelectedIndex = 0;
                }
                else
                {
                    _rtbComputerDetails.Text = "No caller computers or client IP addresses recorded for this account.\r\n(Some authentications like NTLM or direct LDAP queries may omit workstation names).";
                }
            }

            HashSet<string> combinedKeys = new HashSet<string>(callerMap.Keys, StringComparer.OrdinalIgnoreCase);
            foreach (var k in ipMap.Keys) combinedKeys.Add(k);

            RenderAccountDetails(user, combinedKeys);
        }

        private void FetchTargetedForensicEvents(UserRecord user, string domSnapshot, List<string> dcs, int windowDays, int querySeq)
        {
            if (user == null || dcs == null || dcs.Count == 0) return;
            string sam = user.SamAccountName;
            string dom = !string.IsNullOrEmpty(domSnapshot) ? domSnapshot : Environment.GetEnvironmentVariable("USERDNSDOMAIN");

            string samLit = FormatXPathLiteral(sam);
            if (samLit == null) return; // Reject characters unsafe for Windows Event Log XPath 1.0 literal

            string userTargetFilter;
            if (!string.IsNullOrEmpty(dom) && !dom.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
            {
                string upnLit = FormatXPathLiteral(sam + "@" + dom);
                if (upnLit != null)
                {
                    userTargetFilter = string.Format("(*[EventData[Data[@Name='TargetUserName']={0}]] or *[EventData[Data[@Name='TargetUserName']={1}]] or *[EventData[Data[@Name='SamAccountName']={0}]])", samLit, upnLit);
                }
                else
                {
                    userTargetFilter = string.Format("(*[EventData[Data[@Name='TargetUserName']={0}]] or *[EventData[Data[@Name='SamAccountName']={0}]])", samLit);
                }
            }
            else
            {
                userTargetFilter = string.Format("(*[EventData[Data[@Name='TargetUserName']={0}]] or *[EventData[Data[@Name='SamAccountName']={0}]])", samLit);
            }

            long lockoutWindowMs = (long)Math.Max(1, windowDays) * 86400000L;
            string xpath = string.Format(
                "*[System[(((EventID=4625 or EventID=4771 or EventID=4740 or EventID=4776 or EventID=4767 or EventID=4724) and TimeCreated[timediff(@SystemTime) <= {0}]) or (EventID=4624 and TimeCreated[timediff(@SystemTime) <= 86400000]))]] and {1}",
                lockoutWindowMs,
                userTargetFilter);

            List<LockoutEventItem> deepEvents = new List<LockoutEventItem>();
            object deepLock = new object();

            RunBoundedParallel(dcs, 4, delegate(string dc)
            {
                if (this.IsDisposed || querySeq != _forensicsQuerySeq) return;
                List<LockoutEventItem> dcEvents = new List<LockoutEventItem>();
                try
                {
                    // Targeted query strictly for this single user, bounded to selected window (4624 capped at 24h), NEWEST FIRST (max 50 per DC)
                    EventLogQuery query = new EventLogQuery("Security", PathType.LogName, xpath);
                    query.ReverseDirection = true;
                    using (EventLogSession elSession = CreateEventLogSession(dc, dom))
                    {
                        query.Session = elSession;
                        Stopwatch dcSw = Stopwatch.StartNew();

                        using (EventLogReader reader = new EventLogReader(query))
                        {
                            EventRecord record;
                            int count = 0;
                            while (count < 50 && (record = reader.ReadEvent(TimeSpan.FromSeconds(3))) != null)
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

                                    string xml = null;
                                    try { xml = record.ToXml(); } catch { }

                                    if (id == 4625)
                                    {
                                        sourceIp = GetNamedEventDataFromXml(xml, "IpAddress");
                                        caller = GetNamedEventDataFromXml(xml, "WorkstationName");
                                        logonType = GetNamedEventDataFromXml(xml, "LogonType");
                                        subStatus = GetNamedEventDataFromXml(xml, "SubStatus");
                                        if (string.IsNullOrEmpty(subStatus) || subStatus == "0x0") subStatus = GetNamedEventDataFromXml(xml, "Status");
                                    }
                                    else if (id == 4771)
                                    {
                                        sourceIp = GetNamedEventDataFromXml(xml, "ClientAddress");
                                        if (string.IsNullOrEmpty(sourceIp)) sourceIp = GetNamedEventDataFromXml(xml, "IpAddress");
                                        subStatus = GetNamedEventDataFromXml(xml, "Status");
                                        if (string.IsNullOrEmpty(subStatus)) subStatus = GetNamedEventDataFromXml(xml, "FailureCode");
                                    }
                                    else if (id == 4624)
                                    {
                                        caller = GetNamedEventDataFromXml(xml, "WorkstationName");
                                        sourceIp = GetNamedEventDataFromXml(xml, "IpAddress");
                                        logonType = GetNamedEventDataFromXml(xml, "LogonType");
                                    }
                                    else if (id == 4740)
                                    {
                                        // Event 4740 stores caller computer in TargetDomainName
                                        caller = GetNamedEventDataFromXml(xml, "TargetDomainName");
                                        subStatus = "Account Locked Out";
                                    }
                                    else if (id == 4776)
                                    {
                                        caller = GetNamedEventDataFromXml(xml, "Workstation");
                                        subStatus = GetNamedEventDataFromXml(xml, "Status");
                                        if (string.IsNullOrEmpty(subStatus)) subStatus = "Validated";
                                    }
                                    else if (id == 4767)
                                    {
                                        string sUser = GetNamedEventDataFromXml(xml, "SubjectUserName");
                                        string sDom = GetNamedEventDataFromXml(xml, "SubjectDomainName");
                                        if (!string.IsNullOrEmpty(sUser))
                                            unlockedByVal = !string.IsNullOrEmpty(sDom) ? sDom + "\\" + sUser : sUser;
                                        subStatus = "Account Unlocked";
                                    }
                                    else if (id == 4724)
                                    {
                                        string sUser = GetNamedEventDataFromXml(xml, "SubjectUserName");
                                        string sDom = GetNamedEventDataFromXml(xml, "SubjectDomainName");
                                        if (!string.IsNullOrEmpty(sUser))
                                            unlockedByVal = !string.IsNullOrEmpty(sDom) ? sDom + "\\" + sUser : sUser;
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
                catch (Exception ex)
                {
                    Debug.WriteLine("Targeted event query error on " + dc + ": " + ex.Message);
                }

                if (dcEvents.Count > 0)
                {
                    lock (deepLock)
                    {
                        deepEvents.AddRange(dcEvents);
                    }
                }
            });

            if (deepEvents.Count > 0)
            {
                SafeBeginInvoke((Action)(() =>
                {
                    if (querySeq != _forensicsQuerySeq) return;
                    if (_selectedUser != null && string.Equals(_selectedUser.SamAccountName, sam, StringComparison.OrdinalIgnoreCase))
                    {
                        HashSet<string> seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        foreach (var existing in _selectedUser.Events)
                        {
                            seenKeys.Add(string.Format("{0}|{1}|{2}", existing.EventId, existing.RecordId, existing.DomainController ?? ""));
                        }

                        bool added = false;
                        foreach (var de in deepEvents)
                        {
                            string key = string.Format("{0}|{1}|{2}", de.EventId, de.RecordId, de.DomainController ?? "");
                            if (seenKeys.Add(key))
                            {
                                _selectedUser.Events.Add(de);
                                added = true;
                            }
                        }

                        if (added)
                        {
                            _selectedUser.Events.Sort((a, b) => b.TimeCreated.CompareTo(a.TimeCreated));
                            _selectedUser.EventCount = _selectedUser.Events.Count;
                            if (_selectedUser.Events.Count > 0)
                            {
                                _selectedUser.LatestEventTime = _selectedUser.Events[0].TimeCreated;
                                LockoutEventItem latestLock = _selectedUser.Events.Find(ev => !string.IsNullOrEmpty(ev.CallerComputer));
                                if (latestLock != null)
                                {
                                    _selectedUser.LatestCaller = latestLock.CallerComputer;
                                    _selectedUser.LatestDC = latestLock.DomainController;
                                }
                            }
                            RefreshAccountListItemText(_selectedUser);
                            PopulateCallerComputersAndRender(_selectedUser, true);
                        }
                    }
                }));
            }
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
            HighlightAllMatches(rtb, "[CONFIRMED STALE CREDENTIALS]", colLocked, FontStyle.Bold);
            HighlightAllMatches(rtb, "[MUST CHANGE PASSWORD]", colWarning, FontStyle.Bold);

            rtb.Select(0, 0);
            if (originalSelectionStart >= 0 && originalSelectionStart <= rtb.TextLength)
            {
                int safeLen = (originalSelectionLength >= 0 && originalSelectionStart + originalSelectionLength <= rtb.TextLength)
                    ? originalSelectionLength
                    : 0;
                rtb.Select(originalSelectionStart, safeLen);
            }
        }

        private void HighlightAllMatches(RichTextBox rtb, string searchStr, Color color, FontStyle style)
        {
            if (string.IsNullOrEmpty(searchStr)) return;
            Font targetFont = (style == FontStyle.Bold && _monoBold != null) ? _monoBold : _monoRegular;
            int index = 0;
            while ((index = rtb.Find(searchStr, index, RichTextBoxFinds.None)) >= 0)
            {
                rtb.SelectionStart = index;
                rtb.SelectionLength = searchStr.Length;
                rtb.SelectionColor = color;
                if (style != FontStyle.Regular && targetFont != null)
                {
                    rtb.SelectionFont = targetFont;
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

            string pwdExpStr;
            if (u.PasswordNeverExpires)
            {
                pwdExpStr = "Never (Password Never Expires enabled)";
            }
            else if (u.MustChangePasswordAtNextLogon)
            {
                pwdExpStr = "Expired / Must change at next logon";
            }
            else if (u.PasswordExpires.HasValue)
            {
                pwdExpStr = u.PasswordExpires.Value < DateTime.Now
                    ? string.Format("{0:yyyy-MM-dd HH:mm:ss} (EXPIRED)", u.PasswordExpires.Value)
                    : u.PasswordExpires.Value.ToString("yyyy-MM-dd HH:mm:ss");
            }
            else
            {
                pwdExpStr = "Subject to Active Directory Domain Policy";
            }
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Password Expiry Status", pwdExpStr));
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Account Expiration", u.AccountExpires.HasValue ? u.AccountExpires.Value.ToString("yyyy-MM-dd HH:mm:ss") : "Never"));

            string policyDesc = !string.IsNullOrEmpty(u.ResultantPSO)
                ? string.Format("Fine-Grained Password Policy (PSO: '{0}')", u.ResultantPSO)
                : "Default Domain Password Policy";
            sb.AppendLine(string.Format("  {0,-26} | {1}", "Password Policy (PSO)", policyDesc));

            if (_domainPolicy != null)
            {
                string threshStr = _domainPolicy.LockoutThreshold.HasValue
                    ? (_domainPolicy.LockoutThreshold.Value == 0 ? "0 (Account lockout disabled)" : _domainPolicy.LockoutThreshold.Value + " invalid attempts")
                    : "(unknown)";
                sb.AppendLine(string.Format("  {0,-26} | Threshold: {1} | Duration: {2} | Reset: {3}",
                    "Domain Lockout Policy",
                    threshStr,
                    _domainPolicy.LockoutDurationText ?? "(unknown)",
                    _domainPolicy.ObservationWindowText ?? "(unknown)"));
                sb.AppendLine(string.Format("  {0,-26} | Max Age: {1} | Min Length: {2}",
                    "Domain Password Policy",
                    _domainPolicy.MaxPasswordAgeText ?? "(unknown)",
                    _domainPolicy.MinPasswordLength.HasValue ? _domainPolicy.MinPasswordLength.Value.ToString() : "(unknown)"));
            }

            // Check for previous unlock events (Event 4767) vs Automatic Policy Timer Expiration (FGPP / Domain)
            LockoutEventItem latestUnlock = u.Events.Find(ev => ev.EventId == 4767);
            LockoutEventItem latestLockout = u.Events.Find(ev => ev.EventId == 4740);

            bool manualUnlockAfterLatestLock = (latestUnlock != null) && (latestLockout == null || latestUnlock.TimeCreated >= latestLockout.TimeCreated);
            if (manualUnlockAfterLatestLock)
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
                if (latestUnlock != null)
                {
                    sb.AppendLine(string.Format("  {0,-26} | {1} ({2:yyyy-MM-dd HH:mm:ss} - predates latest lockout)",
                        "Prior Manual Unlock",
                        string.IsNullOrEmpty(latestUnlock.UnlockedBy) ? "(Administrator not recorded)" : latestUnlock.UnlockedBy,
                        latestUnlock.TimeCreated));
                }
                else
                {
                    sb.AppendLine(string.Format("  {0,-26} | {1}", "Last Unlocked By", "(No 4767 unlock events in cached Security log)"));
                }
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
            _statusLabel.Text = string.Format("Selected {0}. Choose a caller computer in the middle column to inspect network status and sessions.", u.SamAccountName);
        }

        // -------------------------------------------------------------
        // CALLER COMPUTER SELECTION & QUERY COMPUTER AD + QUSER
        // -------------------------------------------------------------
        // -------------------------------------------------------------
        // CALLER COMPUTER & NOTABLE IP SELECTION
        // -------------------------------------------------------------
        private void CallerSelectionChanged(object sender, EventArgs e)
        {
            if (_suppressComputerSelection) return;
            if (_lstCallerComputers != null && _lstCallerComputers.SelectedItem != null)
            {
                if (_lstNotableIPs != null && _lstNotableIPs.SelectedIndex != -1)
                {
                    _suppressComputerSelection = true;
                    try { _lstNotableIPs.ClearSelected(); }
                    finally { _suppressComputerSelection = false; }
                }

                CallerComputerItem compItem = _lstCallerComputers.SelectedItem as CallerComputerItem;
                if (compItem == null) return;

                _selectedComputer = compItem.ComputerName;
                _btnRebootComputer.Enabled = IsValidHostTarget(_selectedComputer) && !IsIpAddress(_selectedComputer);

                RenderComputerAdDetails(_selectedComputer, null);
                QueryQUserAsync(_selectedComputer);
            }
        }

        private void NotableIpSelectionChanged(object sender, EventArgs e)
        {
            if (_suppressComputerSelection) return;
            if (_lstNotableIPs != null && _lstNotableIPs.SelectedItem != null)
            {
                if (_lstCallerComputers != null && _lstCallerComputers.SelectedIndex != -1)
                {
                    _suppressComputerSelection = true;
                    try { _lstCallerComputers.ClearSelected(); }
                    finally { _suppressComputerSelection = false; }
                }

                CallerComputerItem ipItem = _lstNotableIPs.SelectedItem as CallerComputerItem;
                if (ipItem == null) return;

                // Determine target for QUSER / AD inspection: use resolved hostname if valid, else IP address
                string resolvedShort = null;
                string targetHost = ipItem.ComputerName;
                if (!string.IsNullOrEmpty(ipItem.ResolvedHostname) && !ipItem.ResolvedHostname.StartsWith("("))
                {
                    resolvedShort = ipItem.ResolvedHostname.Contains(".") ? ipItem.ResolvedHostname.Split('.')[0] : ipItem.ResolvedHostname;
                    targetHost = resolvedShort;
                }

                _selectedComputer = targetHost;
                _btnRebootComputer.Enabled = IsValidHostTarget(_selectedComputer) && !IsIpAddress(_selectedComputer);

                RenderComputerAdDetails(ipItem.ComputerName, resolvedShort);
                QueryQUserAsync(_selectedComputer);
                _statusLabel.Text = IsIpAddress(_selectedComputer)
                    ? string.Format("Selected Notable IP {0} (unresolved hostname). QUSER skipped.", ipItem.ComputerName)
                    : string.Format("Selected Notable IP {0} (Targeting: {1}). Querying QUSER session status...", ipItem.ComputerName, _selectedComputer);
            }
        }

        private void RenderComputerAdDetails(string computerName, string resolvedTargetHost)
        {
            _rtbComputerDetails.Text = string.Format("Querying network status, DNS, and reverse PTR lookup for '{0}'...", computerName);
            int seq = Interlocked.Increment(ref _computerQuerySeq);

            List<string> associatedIps = null;
            if (_lstCallerComputers != null && _lstCallerComputers.SelectedItem != null)
            {
                CallerComputerItem curComp = _lstCallerComputers.SelectedItem as CallerComputerItem;
                if (curComp != null && curComp.AssociatedIPs != null && curComp.AssociatedIPs.Count > 0)
                {
                    associatedIps = new List<string>(curComp.AssociatedIPs);
                }
            }

            string adDomainSnapshot = !string.IsNullOrEmpty(_pdcName)
                ? _pdcName
                : (!string.IsNullOrEmpty(_domainName) && !_domainName.Equals("Unknown", StringComparison.OrdinalIgnoreCase)
                    ? _domainName
                    : (!string.IsNullOrEmpty(_customDomain) ? _customDomain : Environment.GetEnvironmentVariable("USERDNSDOMAIN")));

            ThreadPool.QueueUserWorkItem(state =>
            {
                string infoText;
                try
                {
                    string targetHost = computerName;
                    if (targetHost.StartsWith("IP: ", StringComparison.OrdinalIgnoreCase))
                        targetHost = targetHost.Substring(4).Trim();

                    string resolvedHostname = "(Resolving reverse DNS...)";
                    string resolvedIp = "(Resolving...)";
                    string pingStatus = "Unknown";
                    bool isIpInput = IsIpAddress(targetHost);

                    // 1. Bounded Reverse DNS / Forward DNS resolution (cached for PTR)
                    try
                    {
                        IPAddress addr;
                        if (IPAddress.TryParse(targetHost, out addr))
                        {
                            resolvedIp = targetHost;
                            string ptr = ResolvePtrWithTimeout(targetHost, 1500);
                            if (!string.IsNullOrEmpty(ptr) && !ptr.StartsWith("("))
                            {
                                resolvedHostname = ptr;
                            }
                            else
                            {
                                resolvedHostname = "(Reverse DNS / PTR lookup failed - no hostname found for this IP)";
                            }
                        }
                        else
                        {
                            resolvedHostname = targetHost;
                            List<string> ips = ResolveForwardIpv4WithTimeout(targetHost, 1500);
                            resolvedIp = ips.Count > 0 ? string.Join(", ", ips.ToArray()) : "Unresolved (Not found in DNS or timed out)";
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

                    string infrastructureNote;
                    if (isIpInput && !string.IsNullOrEmpty(resolvedTargetHost))
                    {
                        infrastructureNote = string.Format("\r\n\r\n[RESOLVED HOST NOTICE]:\r\n  Reverse DNS mapped this IP to '{0}'. Querying QUSER sessions against '{0}' on the right panel.", resolvedTargetHost);
                    }
                    else if (isIpInput)
                    {
                        infrastructureNote = "\r\n\r\n[INFRASTRUCTURE / ENDPOINT NOTICE]:\r\n  This item represents a network IP address (e.g., firewall, RADIUS server, VPN gateway, or network appliance) without a resolved Windows hostname. QUSER session queries are skipped.";
                    }
                    else
                    {
                        infrastructureNote = "\r\n\r\nActive and disconnected user sessions on this machine can be queried on the right panel via QUSER.";
                    }

                    // 3. Active Directory Computer Object Inspection (Classification & Operating System)
                    string adComputerInfo = "";
                    string compLookupName = isIpInput
                        ? (!string.IsNullOrEmpty(resolvedHostname) && !resolvedHostname.StartsWith("(") && resolvedHostname.Contains(".") ? resolvedHostname.Split('.')[0] : resolvedHostname)
                        : (targetHost.Contains(".") ? targetHost.Split('.')[0] : targetHost);

                    if (!string.IsNullOrEmpty(compLookupName) && !IsIpAddress(compLookupName) && !compLookupName.StartsWith("("))
                    {
                        try
                        {
                            using (DirectoryEntry root = CreateLdapRootEntry(adDomainSnapshot))
                            using (DirectorySearcher searcher = new DirectorySearcher(root))
                            {
                                searcher.Filter = string.Format("(&(objectCategory=computer)(sAMAccountName={0}$))", EscapeLdapFilter(compLookupName));
                                searcher.PropertiesToLoad.Add("operatingSystem");
                                searcher.PropertiesToLoad.Add("operatingSystemVersion");
                                searcher.PropertiesToLoad.Add("description");
                                searcher.PropertiesToLoad.Add("distinguishedName");
                                searcher.SearchScope = SearchScope.Subtree;
                                searcher.ReferralChasing = ReferralChasingOption.None;
                                searcher.ClientTimeout = TimeSpan.FromSeconds(2);
                                searcher.ServerTimeLimit = TimeSpan.FromSeconds(2);

                                SearchResult sr = searcher.FindOne();
                                if (sr != null)
                                {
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

                SafeBeginInvoke((Action)(() =>
                {
                    if (seq != _computerQuerySeq) return;
                    _rtbComputerDetails.Text = infoText;
                    HighlightRichText(_rtbComputerDetails, _isDarkMode);
                }));
            });
        }

        // -------------------------------------------------------------
        // BOUNDED DNS / PTR HELPERS & HISTORICAL AD EXTRACTION
        // -------------------------------------------------------------
        private static HistoricalAdInfo ExtractHistoricalAdInfo(SearchResult sr, string defaultSam)
        {
            HistoricalAdInfo info = new HistoricalAdInfo();
            info.DisplayName = defaultSam;
            info.UserPrincipalName = defaultSam;
            info.EmailAddress = "";
            info.Department = "";
            info.Title = "";

            if (sr == null) return info;

            int uac = (sr.Properties.Contains("useraccountcontrol") && sr.Properties["useraccountcontrol"].Count > 0)
                ? Convert.ToInt32(sr.Properties["useraccountcontrol"][0]) : 0;
            info.IsDisabled = (uac & 2) != 0;
            info.PasswordNeverExpires = (uac & 0x10000) != 0;

            if (sr.Properties.Contains("displayname") && sr.Properties["displayname"].Count > 0)
                info.DisplayName = sr.Properties["displayname"][0].ToString();
            if (sr.Properties.Contains("userprincipalname") && sr.Properties["userprincipalname"].Count > 0)
                info.UserPrincipalName = sr.Properties["userprincipalname"][0].ToString();
            if (sr.Properties.Contains("mail") && sr.Properties["mail"].Count > 0)
                info.EmailAddress = sr.Properties["mail"][0].ToString();
            if (sr.Properties.Contains("department") && sr.Properties["department"].Count > 0)
                info.Department = sr.Properties["department"][0].ToString();
            if (sr.Properties.Contains("title") && sr.Properties["title"].Count > 0)
                info.Title = sr.Properties["title"][0].ToString();
            if (sr.Properties.Contains("badpwdcount") && sr.Properties["badpwdcount"].Count > 0)
                info.BadPasswordCount = Convert.ToInt32(sr.Properties["badpwdcount"][0]);

            if (sr.Properties.Contains("pwdlastset") && sr.Properties["pwdlastset"].Count > 0)
            {
                long ft = GetInt64FromLargeInt(sr.Properties["pwdlastset"][0]);
                if (ft == 0) info.MustChangePasswordAtNextLogon = true;
                else { try { info.PasswordLastSet = DateTime.FromFileTime(ft); } catch { } }
            }
            if (sr.Properties.Contains("msds-userpasswordexpirytimecomputed") && sr.Properties["msds-userpasswordexpirytimecomputed"].Count > 0)
            {
                long ft = GetInt64FromLargeInt(sr.Properties["msds-userpasswordexpirytimecomputed"][0]);
                if (ft > 0 && ft != 9223372036854775807L && ft != 0x7FFFFFFFFFFFFFFFL)
                {
                    try { info.PasswordExpires = DateTime.FromFileTime(ft); } catch { }
                }
            }
            if (sr.Properties.Contains("badpasswordtime") && sr.Properties["badpasswordtime"].Count > 0)
            {
                long ft = GetInt64FromLargeInt(sr.Properties["badpasswordtime"][0]);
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
                if (ft > 0 && ft != 9223372036854775807L && ft != 0x7FFFFFFFFFFFFFFFL)
                {
                    try { info.AccountExpires = DateTime.FromFileTime(ft); } catch { }
                }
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
            return info;
        }

        private string ResolvePtrWithTimeout(string ipString, int timeoutMs)
        {
            if (string.IsNullOrEmpty(ipString)) return "(cannot resolve)";
            lock (_ptrCacheLock)
            {
                string cached;
                if (_ptrCache.TryGetValue(ipString, out cached))
                    return cached;
            }

            IPAddress addr;
            if (!IPAddress.TryParse(ipString, out addr))
                return "(cannot resolve)";

            string result = "(cannot resolve)";
            using (ManualResetEvent done = new ManualResetEvent(false))
            {
                try
                {
                    IAsyncResult ar = Dns.BeginGetHostEntry(addr, delegate(IAsyncResult res)
                    {
                        try
                        {
                            IPHostEntry entry = Dns.EndGetHostEntry(res);
                            if (entry != null && !string.IsNullOrEmpty(entry.HostName))
                                result = entry.HostName;
                        }
                        catch { }
                        finally
                        {
                            try { done.Set(); } catch { }
                        }
                    }, null);
                    done.WaitOne(timeoutMs, false);
                    if (ar == null) result = "(cannot resolve)";
                }
                catch
                {
                    result = "(cannot resolve)";
                }
            }

            lock (_ptrCacheLock)
            {
                _ptrCache[ipString] = result;
            }
            return result;
        }

        private static List<string> ResolveForwardIpv4WithTimeout(string hostName, int timeoutMs)
        {
            List<string> ips = new List<string>();
            if (string.IsNullOrEmpty(hostName)) return ips;

            using (ManualResetEvent done = new ManualResetEvent(false))
            {
                try
                {
                    Dns.BeginGetHostAddresses(hostName, delegate(IAsyncResult res)
                    {
                        try
                        {
                            IPAddress[] addrs = Dns.EndGetHostAddresses(res);
                            if (addrs != null)
                            {
                                List<string> found = new List<string>();
                                for (int i = 0; i < addrs.Length; i++)
                                {
                                    if (addrs[i].AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                                        found.Add(addrs[i].ToString());
                                }
                                lock (ips) { ips.AddRange(found); }
                            }
                        }
                        catch { }
                        finally
                        {
                            try { done.Set(); } catch { }
                        }
                    }, null);
                    done.WaitOne(timeoutMs, false);
                }
                catch { }
            }

            lock (ips) { return new List<string>(ips); }
        }

        // -------------------------------------------------------------
        // SYSTEM TOOL & SESSION DISCOVERY HELPERS (ZERO P/INVOKE)
        // -------------------------------------------------------------
        private static string ResolveSystemToolPath(string exeName)
        {
            if (!Environment.Is64BitProcess)
            {
                string sysNative = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Sysnative");
                if (Directory.Exists(sysNative))
                {
                    string candidate = Path.Combine(sysNative, exeName);
                    if (File.Exists(candidate)) return candidate;
                }
            }
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exeName);
        }

        private static string CleanQUserTarget(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string s = raw.Trim();
            if (s.StartsWith("IP: ", StringComparison.OrdinalIgnoreCase)) s = s.Substring(4).Trim();
            while (s.StartsWith("\\")) s = s.Substring(1);
            return s.Trim();
        }

        private static bool IsLocalMachineTarget(string target)
        {
            if (string.IsNullOrEmpty(target)) return false;
            string clean = CleanQUserTarget(target);
            if (string.Equals(clean, "localhost", StringComparison.OrdinalIgnoreCase) ||
                clean == "127.0.0.1" || clean == "::1")
                return true;
            string shortTarget = clean.Contains(".") ? clean.Split('.')[0] : clean;
            if (string.Equals(shortTarget, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
            {
                if (!clean.Contains(".")) return true;
                try
                {
                    string localDom = IPGlobalProperties.GetIPGlobalProperties().DomainName;
                    if (!string.IsNullOrEmpty(localDom))
                        return string.Equals(clean, Environment.MachineName + "." + localDom, StringComparison.OrdinalIgnoreCase);
                }
                catch { }
            }
            return false;
        }

        private static bool IsQUserAccessDenied(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            return Regex.IsMatch(text, @"(?i)access is denied|error 5\b|logon failure|error 1326\b|error 1385\b|error 1909\b|unauthorized");
        }

        private static bool IsQUserTimeoutOrRpcUnavailable(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            return Regex.IsMatch(text, @"(?i)rpc server is unavailable|error 1722\b|error 1753\b|error 53\b|network path was not found|timed out|error 0x800706ba");
        }

        private static string GetTargetFqdnCandidate(string host, string domain)
        {
            if (string.IsNullOrEmpty(host) || host.Contains(".") || IsIpAddress(host)) return null;
            if (string.IsNullOrEmpty(domain) || domain.Equals("Unknown", StringComparison.OrdinalIgnoreCase)) return null;
            return host + "." + domain.Trim();
        }

        private bool IsOffOrCrossDomain(string targetDomain)
        {
            if (_useCustomCredentials) return true;
            if (string.IsNullOrEmpty(targetDomain) || targetDomain.Equals("Unknown", StringComparison.OrdinalIgnoreCase)) return false;
            try
            {
                string localDom = IPGlobalProperties.GetIPGlobalProperties().DomainName;
                if (string.IsNullOrEmpty(localDom)) return true;
                return !string.Equals(localDom.Trim(), targetDomain.Trim(), StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static List<string> BuildSessionProbeCandidates(string computerName, List<string> associatedIps, string targetDomain, bool preferFqdn)
        {
            List<string> candidates = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string clean = CleanQUserTarget(computerName);
            string fqdn = GetTargetFqdnCandidate(clean, targetDomain);

            Action<string> add = delegate(string val)
            {
                if (candidates.Count >= 4) return;
                if (string.IsNullOrEmpty(val)) return;
                string trimmed = val.Trim();
                if (!IsValidHostTarget(trimmed)) return;
                if (seen.Add(trimmed)) candidates.Add(trimmed);
            };

            if (preferFqdn)
            {
                add(fqdn);
                if (associatedIps != null)
                {
                    for (int i = 0; i < associatedIps.Count; i++) add(associatedIps[i]);
                }
                add(clean);
            }
            else
            {
                add(clean);
                add(fqdn);
                if (associatedIps != null)
                {
                    for (int i = 0; i < associatedIps.Count; i++) add(associatedIps[i]);
                }
            }
            return candidates;
        }

        private static List<QUserSessionItem> ParseQUserOutput(string output, string targetAccount, string liveHost, string querySource)
        {
            List<QUserSessionItem> list = new List<QUserSessionItem>();
            if (string.IsNullOrEmpty(output)) return list;
            string[] lines = output.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            Regex rowRx = new Regex(@"^(?<user>\S+)\s+(?:(?<sess>[^\s0-9]\S*)\s+)?(?<id>[0-9]+)\s+(?<state>\S+)\s+(?<idle>\S+)\s+(?<logon>.+)$");
            for (int i = 0; i < lines.Length; i++)
            {
                string trimmed = lines[i].Trim();
                if (trimmed.StartsWith("USERNAME", StringComparison.OrdinalIgnoreCase)) continue;
                if (trimmed.StartsWith(">")) trimmed = trimmed.Substring(1).Trim();
                Match m = rowRx.Match(trimmed);
                if (m.Success)
                {
                    string uName = m.Groups["user"].Value;
                    bool isTarget = !string.IsNullOrEmpty(targetAccount) && string.Equals(uName, targetAccount, StringComparison.OrdinalIgnoreCase);
                    list.Add(new QUserSessionItem
                    {
                        UserName = uName,
                        SessionName = m.Groups["sess"].Value,
                        SessionId = m.Groups["id"].Value,
                        State = m.Groups["state"].Value,
                        IdleTime = m.Groups["idle"].Value,
                        LogonTime = m.Groups["logon"].Value.Trim(),
                        IsTargetUser = isTarget,
                        LiveHost = liveHost,
                        QuerySource = querySource
                    });
                }
            }
            return list;
        }

        private static bool TryExecuteQWinsta(string target, bool isLocal, int timeoutMs, string targetAccount, out List<QUserSessionItem> sessions, out int nonUserCount, out string error, out bool accessDenied, out bool rpcUnavailable)
        {
            sessions = new List<QUserSessionItem>();
            nonUserCount = 0;
            error = null;
            accessDenied = false;
            rpcUnavailable = false;
            try
            {
                string qwinstaExe = ResolveSystemToolPath("qwinsta.exe");
                string args = isLocal ? "" : ("/server:" + target);
                string output, stderr;
                int exitCode;
                bool timedOut;
                RunProcessWithTimeout(qwinstaExe, args, timeoutMs, out output, out stderr, out exitCode, out timedOut);

                if (timedOut)
                {
                    rpcUnavailable = true;
                    error = "qwinsta timed out";
                    return false;
                }

                string combined = (output ?? "") + "\r\n" + (stderr ?? "");
                if (IsQUserAccessDenied(combined))
                {
                    accessDenied = true;
                    error = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : "Access is denied.";
                    return false;
                }
                if (IsQUserTimeoutOrRpcUnavailable(combined))
                {
                    rpcUnavailable = true;
                    error = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : "RPC server is unavailable.";
                    return false;
                }
                if (exitCode != 0 && string.IsNullOrWhiteSpace(output))
                {
                    error = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : ("qwinsta exit code " + exitCode);
                    return false;
                }

                string[] lines = (output ?? "").Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                int userColIdx = -1;
                int idColIdx = -1;
                for (int i = 0; i < lines.Length; i++)
                {
                    string rawLine = lines[i];
                    if (rawLine.TrimStart().StartsWith("SESSIONNAME", StringComparison.OrdinalIgnoreCase))
                    {
                        userColIdx = rawLine.IndexOf("USERNAME", StringComparison.OrdinalIgnoreCase);
                        idColIdx = rawLine.IndexOf("ID", StringComparison.OrdinalIgnoreCase);
                        break;
                    }
                }

                Regex qwRx = new Regex(@"^(?<sess>\S+)\s+(?:(?<user>\S+)\s+)?(?<id>[0-9]+)\s+(?<state>\S+)");
                for (int i = 0; i < lines.Length; i++)
                {
                    string rawLine = lines[i];
                    string trimmed = rawLine.Trim();
                    if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith("SESSIONNAME", StringComparison.OrdinalIgnoreCase)) continue;
                    string sName = "";
                    string uName = "";
                    string sId = "";
                    string sState = "";

                    if (userColIdx > 0 && idColIdx > userColIdx && rawLine.Length > userColIdx)
                    {
                        string colSess = rawLine.Substring(0, Math.Min(userColIdx, rawLine.Length)).Trim().TrimStart('>').Trim();
                        string rest = rawLine.Substring(userColIdx).Trim();
                        Match rm = Regex.Match(rest, @"^(?:(?<user>[^\s0-9]\S*)\s+)?(?<id>[0-9]+)\s+(?<state>\S+)");
                        if (!rm.Success) continue;
                        sName = colSess;
                        uName = rm.Groups["user"].Value;
                        sId = rm.Groups["id"].Value;
                        sState = rm.Groups["state"].Value;
                    }
                    else
                    {
                        if (trimmed.StartsWith(">")) trimmed = trimmed.Substring(1).Trim();
                        Match m = qwRx.Match(trimmed);
                        if (!m.Success) continue;
                        sName = m.Groups["sess"].Value;
                        uName = m.Groups["user"].Value;
                        sId = m.Groups["id"].Value;
                        sState = m.Groups["state"].Value;

                        // On disconnected user sessions, SESSIONNAME is blank so the single token is the username
                        bool isSystemName = sName.Equals("services", StringComparison.OrdinalIgnoreCase) ||
                                            sName.Equals("console", StringComparison.OrdinalIgnoreCase) ||
                                            sName.StartsWith("rdp-tcp", StringComparison.OrdinalIgnoreCase) ||
                                            sName.StartsWith("ica-tcp", StringComparison.OrdinalIgnoreCase);
                        if (string.IsNullOrEmpty(uName) && !isSystemName &&
                            (sState.Equals("Disc", StringComparison.OrdinalIgnoreCase) || sState.Equals("Disconnected", StringComparison.OrdinalIgnoreCase)))
                        {
                            uName = sName;
                            sName = "";
                        }
                    }

                    if (string.IsNullOrEmpty(uName) ||
                        sName.Equals("services", StringComparison.OrdinalIgnoreCase) ||
                        sState.Equals("Listen", StringComparison.OrdinalIgnoreCase) ||
                        sId == "0")
                    {
                        nonUserCount++;
                        continue;
                    }

                    bool isTarget = !string.IsNullOrEmpty(targetAccount) && string.Equals(uName, targetAccount, StringComparison.OrdinalIgnoreCase);
                    sessions.Add(new QUserSessionItem
                    {
                        UserName = uName,
                        SessionName = sName,
                        SessionId = sId,
                        State = sState,
                        IdleTime = "-",
                        LogonTime = "(via qwinsta)",
                        IsTargetUser = isTarget,
                        LiveHost = target,
                        QuerySource = "qwinsta"
                    });
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static string ExtractXmlTagValue(string xml, string tagName)
        {
            if (string.IsNullOrEmpty(xml) || string.IsNullOrEmpty(tagName)) return null;
            string pattern = string.Format(@"<{0}(?:\s[^>]*)?>([^<]*)</{0}>", Regex.Escape(tagName));
            Match m = Regex.Match(xml, pattern, RegexOptions.IgnoreCase);
            if (m.Success) return DecodeXmlEntities(m.Groups[1].Value).Trim();
            return null;
        }

        private bool TryQuerySessionsFromEventLog(string target, string domain, string targetAccount, out List<QUserSessionItem> sessions, out string error)
        {
            sessions = new List<QUserSessionItem>();
            error = null;

            SessionAuthentication[] authModes = _useCustomCredentials
                ? new SessionAuthentication[] { SessionAuthentication.Default, SessionAuthentication.Ntlm }
                : new SessionAuthentication[] { SessionAuthentication.Default };

            string xpath = "*[System[(EventID=21 or EventID=22 or EventID=23 or EventID=24 or EventID=25 or EventID=39 or EventID=40) and TimeCreated[timediff(@SystemTime) <= 604800000]]]";
            string lastErr = null;

            for (int a = 0; a < authModes.Length; a++)
            {
                try
                {
                    Dictionary<string, QUserSessionItem> latestById = new Dictionary<string, QUserSessionItem>(StringComparer.OrdinalIgnoreCase);
                    HashSet<string> loggedOffIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    EventLogQuery query = new EventLogQuery("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", PathType.LogName, xpath);
                    query.ReverseDirection = true;

                    using (EventLogSession elSession = IsLocalMachineTarget(target) ? new EventLogSession() : CreateEventLogSession(target, domain, authModes[a]))
                    {
                        query.Session = elSession;
                        Stopwatch sw = Stopwatch.StartNew();
                        using (EventLogReader reader = new EventLogReader(query))
                        {
                            EventRecord rec;
                            int count = 0;
                            while (count < 80 && (rec = reader.ReadEvent(TimeSpan.FromSeconds(2))) != null)
                            {
                                using (rec)
                                {
                                    if (sw.ElapsedMilliseconds > 1500) break;
                                    count++;
                                    int eid = rec.Id;
                                    string xml = null;
                                    try { xml = rec.ToXml(); } catch { }
                                    string sId = ExtractXmlTagValue(xml, "SessionID");
                                    if (string.IsNullOrEmpty(sId)) continue;
                                    if (loggedOffIds.Contains(sId) || latestById.ContainsKey(sId)) continue;

                                    if (eid == 23)
                                    {
                                        loggedOffIds.Add(sId);
                                        continue;
                                    }

                                    string rawUser = ExtractXmlTagValue(xml, "User");
                                    string uName = NormalizeAccount(rawUser);
                                    if (string.IsNullOrEmpty(uName)) continue;

                                    string stateLabel = "Active (Log)";
                                    if (eid == 24 || eid == 39 || eid == 40) stateLabel = "Disc (Log)";
                                    else if (eid == 25) stateLabel = "Reconn (Log)";

                                    DateTime evTime = rec.TimeCreated ?? DateTime.Now;
                                    bool isTarget = !string.IsNullOrEmpty(targetAccount) && string.Equals(uName, targetAccount, StringComparison.OrdinalIgnoreCase);

                                    latestById[sId] = new QUserSessionItem
                                    {
                                        UserName = uName,
                                        SessionName = "",
                                        SessionId = sId,
                                        State = stateLabel,
                                        IdleTime = "-",
                                        LogonTime = evTime.ToString("yyyy-MM-dd HH:mm"),
                                        IsTargetUser = isTarget,
                                        LiveHost = null,
                                        QuerySource = "eventlog"
                                    };
                                }
                            }
                        }
                    }

                    sessions.AddRange(latestById.Values);
                    return true;
                }
                catch (Exception ex)
                {
                    lastErr = ex.Message;
                }
            }

            error = lastErr ?? "Event Log session fallback unavailable.";
            return false;
        }

        private List<string> GetSelectedComputerAssociatedIps()
        {
            if (_lstCallerComputers != null && _lstCallerComputers.SelectedItem != null)
            {
                CallerComputerItem ci = _lstCallerComputers.SelectedItem as CallerComputerItem;
                if (ci != null && ci.AssociatedIPs != null && ci.AssociatedIPs.Count > 0)
                    return new List<string>(ci.AssociatedIPs);
            }
            return null;
        }

        private bool VerifyLiveSessionExists(string liveHost, string sessionId, string sessionUser, string sessionLogon, out string reason)
        {
            reason = null;
            if (string.IsNullOrEmpty(liveHost) || !IsValidHostTarget(liveHost))
            {
                reason = "Invalid live target host.";
                return false;
            }
            bool isLocal = IsLocalMachineTarget(liveHost);
            string quserExe = ResolveSystemToolPath("quser.exe");
            string args = isLocal ? "" : ("/server:" + liveHost);
            string output, stderr;
            int exitCode;
            bool timedOut;
            List<QUserSessionItem> liveSessions = new List<QUserSessionItem>();

            try
            {
                RunProcessWithTimeout(quserExe, args, 5000, out output, out stderr, out exitCode, out timedOut);
                if (!timedOut && !string.IsNullOrWhiteSpace(output))
                {
                    liveSessions = ParseQUserOutput(output, sessionUser, liveHost, "quser");
                }
                else
                {
                    int nonUser;
                    string qwErr;
                    bool denied, rpc;
                    if (TryExecuteQWinsta(liveHost, isLocal, 5000, sessionUser, out liveSessions, out nonUser, out qwErr, out denied, out rpc))
                    {
                        // qwinsta fallback succeeded
                    }
                    else
                    {
                        reason = qwErr ?? (timedOut ? "Timed out verifying live session." : "Could not re-query live sessions.");
                        return false;
                    }
                }
            }
            catch (Exception ex)
            {
                reason = ex.Message;
                return false;
            }

            foreach (QUserSessionItem s in liveSessions)
            {
                if (string.Equals(s.SessionId, sessionId, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(s.UserName, sessionUser, StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrEmpty(sessionLogon) &&
                        !string.IsNullOrEmpty(s.LogonTime) &&
                        !sessionLogon.Equals("(via qwinsta)", StringComparison.OrdinalIgnoreCase) &&
                        !s.LogonTime.Equals("(via qwinsta)", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(s.LogonTime.Trim(), sessionLogon.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    return true;
                }
            }
            reason = "Session ID / User / Logon Time no longer matches a live session on " + liveHost + ". Refresh sessions and try again.";
            return false;
        }

        // -------------------------------------------------------------
        // QUERY SESSIONS (MULTI-TARGET QUSER + QWINSTA + EVENT LOG FALLBACK)
        // -------------------------------------------------------------
        private void QueryQUserAsync(string computerName)
        {
            if (string.IsNullOrEmpty(computerName)) return;

            bool isIpAddress = IsIpAddress(computerName) || computerName.StartsWith("IP: ", StringComparison.OrdinalIgnoreCase);
            if (isIpAddress)
            {
                Interlocked.Increment(ref _quserQuerySeq);
                _lvSessions.Items.Clear();
                _selectedSession = null;
                _btnLogoffUser.Enabled = false;
                _btnLogoffUser.Text = "LOG OFF USER SESSION";
                _progressBar.Visible = false;
                _statusLabel.Text = string.Format("Selected IP address {0}. QUSER remote session query skipped (IP/server infrastructure).", computerName);
                return;
            }

            if (!IsValidHostTarget(computerName))
            {
                Interlocked.Increment(ref _quserQuerySeq);
                _lvSessions.Items.Clear();
                _selectedSession = null;
                _btnLogoffUser.Enabled = false;
                _btnLogoffUser.Text = "LOG OFF USER SESSION";
                _progressBar.Visible = false;
                _statusLabel.Text = string.Format("QUSER skipped: '{0}' is not a valid hostname.", computerName);
                return;
            }

            int seq = Interlocked.Increment(ref _quserQuerySeq);
            string targetAccount = _selectedUser != null ? _selectedUser.SamAccountName : "";
            bool usingCustomCreds = _useCustomCredentials;
            string targetDomain = !string.IsNullOrEmpty(_customDomain) ? _customDomain : _domainName;
            bool preferFqdn = IsOffOrCrossDomain(targetDomain);
            List<string> associatedIps = GetSelectedComputerAssociatedIps();
            List<string> candidates = BuildSessionProbeCandidates(computerName, associatedIps, targetDomain, preferFqdn);

            _lvSessions.Items.Clear();
            _selectedSession = null;
            _btnLogoffUser.Enabled = false;
            _btnLogoffUser.Text = "LOG OFF USER SESSION";
            _progressBar.Visible = true;
            _statusLabel.Text = string.Format("Querying sessions on {0} ({1} candidate target(s))...", computerName, candidates.Count);

            ThreadPool.QueueUserWorkItem(state =>
            {
                List<QUserSessionItem> sessions = new List<QUserSessionItem>();
                List<string> trace = new List<string>();
                string error = null;
                string sourceSummary = "quser";
                string matchedTarget = null;
                int nonUserSessionCount = 0;
                bool sawAccessDenied = false;

                try
                {
                    string quserExe = ResolveSystemToolPath("quser.exe");
                    for (int ci = 0; ci < candidates.Count; ci++)
                    {
                        string target = candidates[ci];
                        bool isLocal = IsLocalMachineTarget(target);
                        string args = isLocal ? "" : ("/server:" + target);
                        string output, stderr;
                        int exitCode;
                        bool timedOut;

                        RunProcessWithTimeout(quserExe, args, 2500, out output, out stderr, out exitCode, out timedOut);

                        if (timedOut)
                        {
                            trace.Add(target + ": quser timed out (2.5s)");
                            continue;
                        }

                        string combined = (output ?? "") + "\r\n" + (stderr ?? "");
                        if (IsQUserAccessDenied(combined))
                        {
                            sawAccessDenied = true;
                            trace.Add(target + ": quser access denied");
                            error = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : "Access is denied.";
                            break;
                        }

                        if (Regex.IsMatch(combined, "(?i)no user exists|no session exists|there are no users"))
                        {
                            // Cross-check with qwinsta to report system/listener sessions
                            List<QUserSessionItem> qwSessions;
                            int qwNonUser;
                            string qwErr;
                            bool qwDenied, qwRpc;
                            if (TryExecuteQWinsta(target, isLocal, 2500, targetAccount, out qwSessions, out qwNonUser, out qwErr, out qwDenied, out qwRpc))
                            {
                                nonUserSessionCount = qwNonUser;
                                if (qwSessions.Count > 0)
                                {
                                    sessions = qwSessions;
                                    sourceSummary = "qwinsta";
                                }
                                else
                                {
                                    sourceSummary = "quser+qwinsta";
                                }
                            }
                            matchedTarget = target;
                            trace.Add(target + ": 0 user sessions" + (nonUserSessionCount > 0 ? (" (" + nonUserSessionCount + " system/listener)") : ""));
                            error = null;
                            break;
                        }

                        if (IsQUserTimeoutOrRpcUnavailable(combined))
                        {
                            trace.Add(target + ": quser RPC unavailable");
                            error = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : "RPC server unavailable.";
                            continue;
                        }

                        List<QUserSessionItem> parsed = ParseQUserOutput(output, targetAccount, target, isLocal ? "quser-local" : "quser");
                        if (parsed.Count > 0)
                        {
                            sessions = parsed;
                            matchedTarget = target;
                            sourceSummary = isLocal ? "quser (local)" : "quser";
                            trace.Add(target + ": quser returned " + parsed.Count + " session(s)");
                            error = null;
                            break;
                        }

                        // Exit code 0 or ambiguous output -> try qwinsta cross-check on this target
                        List<QUserSessionItem> fallbackQw;
                        int fbNonUser;
                        string fbErr;
                        bool fbDenied, fbRpc;
                        if (TryExecuteQWinsta(target, isLocal, 2500, targetAccount, out fallbackQw, out fbNonUser, out fbErr, out fbDenied, out fbRpc))
                        {
                            sessions = fallbackQw;
                            nonUserSessionCount = fbNonUser;
                            matchedTarget = target;
                            sourceSummary = isLocal ? "qwinsta (local)" : "qwinsta";
                            trace.Add(target + ": qwinsta returned " + fallbackQw.Count + " user / " + fbNonUser + " system");
                            error = null;
                            break;
                        }
                        else if (fbDenied)
                        {
                            sawAccessDenied = true;
                            error = fbErr;
                            trace.Add(target + ": qwinsta access denied");
                            break;
                        }
                        else
                        {
                            string briefErr = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : (fbErr ?? ("exit " + exitCode));
                            trace.Add(target + ": " + briefErr);
                            error = briefErr;
                        }
                    }

                    // Fallback: Pure managed Event Log session history (LSM Operational log)
                    // NOTE: Event Log rows have LiveHost = null so logoff.exe cannot run on them.
                    if (matchedTarget == null && candidates.Count > 0)
                    {
                        for (int ci = 0; ci < Math.Min(2, candidates.Count); ci++)
                        {
                            string elTarget = candidates[ci];
                            List<QUserSessionItem> elSessions;
                            string elErr;
                            if (TryQuerySessionsFromEventLog(elTarget, targetDomain, targetAccount, out elSessions, out elErr))
                            {
                                sessions = elSessions;
                                matchedTarget = elTarget;
                                sourceSummary = "Event Log fallback (read-only)";
                                trace.Add(elTarget + ": LSM Event Log returned " + elSessions.Count + " session(s)");
                                error = null;
                                break;
                            }
                            else
                            {
                                trace.Add(elTarget + ": Event Log fallback failed (" + (elErr ?? "error") + ")");
                            }
                        }
                    }

                    if (matchedTarget == null)
                    {
                        if (string.IsNullOrEmpty(error))
                            error = "Remote session tools could not reach " + computerName + ".";
                        if (usingCustomCreds && (sawAccessDenied || IsQUserAccessDenied(error) || IsQUserTimeoutOrRpcUnavailable(error)))
                        {
                            error += " (quser/qwinsta use the Windows process token; on a non-domain PC, launch with 'runas /netonly'.)";
                        }
                    }
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                }

                string traceText = string.Join("\r\n", trace.ToArray());

                SafeBeginInvoke((Action)(() =>
                {
                    if (seq != _quserQuerySeq) return;
                    _progressBar.Visible = false;
                    _lvSessions.Items.Clear();

                    if (matchedTarget == null && error != null)
                    {
                        _statusLabel.Text = string.Format("Session query notice for {0}: {1}", computerName, error);
                        ListViewItem errItem = new ListViewItem("(Sessions unavailable)");
                        errItem.SubItems.Add("");
                        errItem.SubItems.Add("Offline");
                        errItem.SubItems.Add("");
                        errItem.SubItems.Add(error);
                        errItem.SubItems.Add("");
                        errItem.ForeColor = _isDarkMode ? Color.FromArgb(148, 163, 184) : Color.DimGray;
                        errItem.ToolTipText = traceText;
                        _lvSessions.Items.Add(errItem);
                        return;
                    }

                    foreach (var s in sessions)
                    {
                        ListViewItem item = new ListViewItem(s.UserName);
                        item.SubItems.Add(s.SessionId);
                        item.SubItems.Add(s.State);
                        item.SubItems.Add(s.IdleTime);
                        item.SubItems.Add(s.LogonTime);
                        item.SubItems.Add(s.IsTargetUser ? "TARGET" : "");
                        item.Tag = s;
                        item.ToolTipText = (s.QuerySource == "eventlog"
                            ? "Read-only session from TerminalServices LSM Event Log (direct remote logoff disabled).\r\n"
                            : ("Live target: " + (s.LiveHost ?? "") + " (" + (s.QuerySource ?? "quser") + ")\r\n")) + traceText;

                        if (s.IsTargetUser)
                        {
                            item.BackColor = _isDarkMode ? Color.FromArgb(127, 29, 29) : Color.FromArgb(254, 226, 226);
                            item.ForeColor = _isDarkMode ? Color.FromArgb(254, 226, 226) : Color.FromArgb(153, 27, 27);
                            item.Font = new Font("Segoe UI", 9.5F, FontStyle.Bold);
                        }
                        else if (s.QuerySource == "eventlog")
                        {
                            item.ForeColor = _isDarkMode ? Color.FromArgb(253, 224, 71) : Color.FromArgb(146, 64, 14);
                        }

                        _lvSessions.Items.Add(item);
                    }

                    if (sessions.Count == 0 && nonUserSessionCount > 0)
                    {
                        ListViewItem infoItem = new ListViewItem("(No user sessions)");
                        infoItem.SubItems.Add("-");
                        infoItem.SubItems.Add("Idle");
                        infoItem.SubItems.Add("-");
                        infoItem.SubItems.Add(string.Format("{0} system/listener session(s) active", nonUserSessionCount));
                        infoItem.SubItems.Add("");
                        infoItem.ForeColor = _isDarkMode ? Color.FromArgb(148, 163, 184) : Color.DimGray;
                        infoItem.ToolTipText = traceText;
                        _lvSessions.Items.Add(infoItem);
                    }

                    string targetNote = !string.IsNullOrEmpty(matchedTarget) ? (" via " + matchedTarget) : "";
                    string sysNote = nonUserSessionCount > 0 ? string.Format(" (+{0} system/listener)", nonUserSessionCount) : "";
                    string logNote = sourceSummary.IndexOf("Event Log", StringComparison.OrdinalIgnoreCase) >= 0 && usingCustomCreds && sawAccessDenied
                        ? " [Logoff requires 'runas /netonly']"
                        : "";
                    _statusLabel.Text = string.Format("{0} returned {1} user session(s){2}{3}.{4}", sourceSummary, sessions.Count, sysNote, targetNote, logNote);
                }));
            });
        }

        // -------------------------------------------------------------
        // SESSION SELECTION & LOGOFF (LIVE RE-VERIFICATION GUARD)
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

            bool isEventLogOnly = string.IsNullOrEmpty(_selectedSession.LiveHost) || string.Equals(_selectedSession.QuerySource, "eventlog", StringComparison.OrdinalIgnoreCase);
            bool canLogoff = !isEventLogOnly && IsValidSessionId(_selectedSession.SessionId) && IsValidHostTarget(_selectedSession.LiveHost);
            _btnLogoffUser.Enabled = canLogoff;
            _btnLogoffUser.Text = string.Format("LOG OFF '{0}'", _selectedSession.UserName.ToUpper());

            if (isEventLogOnly)
            {
                _statusLabel.Text = string.Format("Session {0} for '{1}' came from Event Log history (read-only). Direct logoff requires live RPC ('runas /netonly' off-domain).",
                    _selectedSession.SessionId, _selectedSession.UserName);
            }
            else
            {
                _statusLabel.Text = string.Format("Session {0} for user '{1}' on {2} selected (State: {3}). Click button below to log off this session.",
                    _selectedSession.SessionId, _selectedSession.UserName, _selectedSession.LiveHost, _selectedSession.State);
            }
        }

        private void LogoffUserClick(object sender, EventArgs e)
        {
            if (_selectedSession == null || string.IsNullOrEmpty(_selectedComputer)) return;

            string sessionId = _selectedSession.SessionId;
            string sessionUser = _selectedSession.UserName;
            string sessionState = _selectedSession.State;
            string sessionLogon = _selectedSession.LogonTime;
            string liveHost = _selectedSession.LiveHost;
            bool usingCustomCreds = _useCustomCredentials;

            if (string.IsNullOrEmpty(liveHost) || string.Equals(_selectedSession.QuerySource, "eventlog", StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show("This session came from Event Log history and cannot be directly logged off. Use live RPC (launch with 'runas /netonly' when off-domain) and refresh sessions.",
                    "Logoff Unavailable", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (!IsValidSessionId(sessionId) || !IsValidHostTarget(liveHost))
            {
                MessageBox.Show("Invalid live target host or session ID.", "Logoff Skipped", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string confirmMsg = string.Format(
                "REMOTE LOGOFF\r\n\r\n" +
                "User:        {0}\r\n" +
                "Live Host:   {1}\r\n" +
                "Session ID:  {2}\r\n" +
                "State:       {3}\r\n" +
                "Logon Time:  {4}\r\n\r\n" +
                "The live session will be re-verified right before termination.\r\n" +
                "Are you sure you want to proceed?",
                sessionUser, liveHost, sessionId, sessionState, sessionLogon ?? "");

            DialogResult confirm = MessageBox.Show(confirmMsg, "CONFIRM REMOTE LOGOFF", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            _btnLogoffUser.Enabled = false;
            _statusLabel.Text = string.Format("Re-verifying live session {0} for '{1}' on {2}...", sessionId, sessionUser, liveHost);

            ThreadPool.QueueUserWorkItem(state =>
            {
                string verifyReason;
                if (!VerifyLiveSessionExists(liveHost, sessionId, sessionUser, sessionLogon, out verifyReason))
                {
                    SafeBeginInvoke((Action)(() =>
                    {
                        MessageBox.Show("Logoff aborted before execution.\r\n\r\n" + (verifyReason ?? "Session could not be verified."), "Session Verification Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        _statusLabel.Text = "Logoff aborted: " + (verifyReason ?? "session changed.");
                        _btnLogoffUser.Enabled = (_selectedSession != null && !string.IsNullOrEmpty(_selectedSession.LiveHost));
                    }));
                    return;
                }

                string logoffExe = ResolveSystemToolPath("logoff.exe");
                bool isLocal = IsLocalMachineTarget(liveHost);
                string args = isLocal ? sessionId : string.Format("{0} /server:{1}", sessionId, liveHost);
                string stdout = "";
                string stderr = "";
                int exitCode = -1;
                bool timedOut = false;
                string err = null;

                try
                {
                    RunProcessWithTimeout(logoffExe, args, 15000, out stdout, out stderr, out exitCode, out timedOut);
                }
                catch (Exception ex)
                {
                    err = ex.Message;
                }

                SafeBeginInvoke((Action)(() =>
                {
                    if (err != null)
                    {
                        MessageBox.Show("Failed to log off session: " + err, "Logoff Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        _btnLogoffUser.Enabled = (_selectedSession != null && !string.IsNullOrEmpty(_selectedSession.LiveHost));
                        return;
                    }
                    if (timedOut)
                    {
                        MessageBox.Show(string.Format("logoff.exe timed out after 15 seconds targeting {0}.", liveHost), "Logoff Timeout", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        _btnLogoffUser.Enabled = (_selectedSession != null && !string.IsNullOrEmpty(_selectedSession.LiveHost));
                        return;
                    }
                    if (exitCode == 0)
                    {
                        MessageBox.Show(string.Format("User '{0}' (Session {1}) has been logged off from {2}.", sessionUser, sessionId, liveHost), "Logoff Successful", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        QueryQUserAsync(_selectedComputer);
                    }
                    else
                    {
                        string detail = !string.IsNullOrWhiteSpace(stderr) ? ("\r\n\r\n" + stderr.Trim()) : "";
                        if (usingCustomCreds)
                            detail += "\r\n\r\nNote: logoff.exe uses the Windows process token. On a non-domain PC, launch with 'runas /netonly'.";
                        MessageBox.Show(string.Format("logoff.exe returned exit code {0}.{1}", exitCode, detail), "Notice", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        _btnLogoffUser.Enabled = (_selectedSession != null && !string.IsNullOrEmpty(_selectedSession.LiveHost));
                    }
                }));
            });
        }

        // -------------------------------------------------------------
        // UNLOCK ACCOUNT ACTION (TARGETS PDC EMULATOR WHEN DISCOVERED)
        // -------------------------------------------------------------
        private void UnlockAccountClick(object sender, EventArgs e)
        {
            if (_selectedUser == null) return;

            // Capture target account before refreshing lists so a subsequent password reset targets the right user
            UserRecord targetUser = _selectedUser;
            string sam = targetUser.SamAccountName;
            string unlockTarget = !string.IsNullOrEmpty(_pdcName) ? _pdcName : _domainName;

            DialogResult confirm = MessageBox.Show(
                string.Format("Do you want to unlock the account '{0}' in Active Directory?\r\n\r\nThis clears the account lockout only. It does not change the password.", sam),
                "Confirm Account Unlock",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (confirm != DialogResult.Yes) return;

            try
            {
                // Native LDAP unlock on PDC Emulator (or domain): set lockoutTime = 0
                using (DirectoryEntry root = CreateLdapRootEntry(unlockTarget))
                using (DirectorySearcher searcher = new DirectorySearcher(root))
                {
                    searcher.Filter = string.Format("(&(objectCategory=person)(objectClass=user)(samaccountname={0}))", EscapeLdapFilter(sam));
                    searcher.ReferralChasing = ReferralChasingOption.None;
                    SearchResult res = searcher.FindOne();
                    if (res != null)
                    {
                        using (DirectoryEntry entry = GetDirectoryEntryFromPath(res.Path))
                        {
                            entry.Properties["lockoutTime"].Value = 0;
                            entry.CommitChanges();
                        }

                        targetUser.IsCurrentlyLocked = false;
                        _currentLockedUsers.Remove(targetUser);
                        if (!_historicalUsers.Contains(targetUser))
                        {
                            _historicalUsers.Insert(0, targetUser);
                        }
                        _countsLabel.Text = string.Format("Locked: {0}  |  Historical: {1}", _currentLockedUsers.Count, _historicalUsers.Count);
                        PopulateAccountLists(targetUser);

                        DialogResult pwdChoice = MessageBox.Show(
                            string.Format("The account '{0}' has been unlocked successfully in Active Directory.\r\n\r\nWould you also like to reset this user's password now?", sam),
                            "Account Unlocked - Reset Password?",
                            MessageBoxButtons.YesNo,
                            MessageBoxIcon.Information);

                        if (pwdChoice == DialogResult.Yes)
                        {
                            ResetPasswordForAccount(sam);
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
            ResetPasswordForAccount(_selectedUser.SamAccountName);
        }

        private void ResetPasswordForAccount(string sam)
        {
            if (string.IsNullOrEmpty(sam)) return;
            string resetTarget = !string.IsNullOrEmpty(_pdcName) ? _pdcName : _domainName;

            using (PasswordPromptForm dlg = new PasswordPromptForm(sam, _isDarkMode))
            {
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    string newPassword = dlg.Password;
                    if (string.IsNullOrWhiteSpace(newPassword))
                    {
                        MessageBox.Show("The new password cannot be blank.", "Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }

                    bool passwordWriteStarted = false;
                    bool passwordChanged = false;
                    bool prevEnabled = _btnResetPassword != null && _btnResetPassword.Enabled;
                    try
                    {
                        if (_btnResetPassword != null) _btnResetPassword.Enabled = false;
                        using (PrincipalContext ctx = CreatePrincipalContext(resetTarget))
                        using (UserPrincipal user = UserPrincipal.FindByIdentity(ctx, IdentityType.SamAccountName, sam))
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
                    catch (Exception ex)
                    {
                        if (passwordWriteStarted)
                        {
                            string detail = passwordChanged
                                ? "The password changed, but AD could not complete the remaining account update. Do not retry the reset until you verify the account."
                                : "The password reset outcome is unknown. Check the account in Active Directory before retrying.";
                            MessageBox.Show(detail + "\r\n\r\n" + ex.Message,
                                "Password Reset Notice", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        }
                        else
                        {
                            MessageBox.Show("Failed to reset password: " + ex.Message, "Password Reset Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        }
                    }
                    finally
                    {
                        if (_btnResetPassword != null && !_btnResetPassword.IsDisposed)
                        {
                            _btnResetPassword.Enabled = prevEnabled && _selectedUser != null;
                        }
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

            string computer = CleanQUserTarget(_selectedComputer);
            bool usingCustomCreds = _useCustomCredentials;
            string targetDomain = !string.IsNullOrEmpty(_customDomain) ? _customDomain : _domainName;
            if (IsOffOrCrossDomain(targetDomain))
            {
                string fqdn = GetTargetFqdnCandidate(computer, targetDomain);
                if (!string.IsNullOrEmpty(fqdn)) computer = fqdn;
            }

            bool isIp = IsIpAddress(computer) || computer.StartsWith("IP: ", StringComparison.OrdinalIgnoreCase);
            if (isIp || !IsValidHostTarget(computer))
            {
                MessageBox.Show("Remote reboot cannot be executed against IP address infrastructure targets or invalid hostnames. Select a managed Windows workstation or server.", "Reboot Skipped", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            int activeCount = 0;
            foreach (ListViewItem li in _lvSessions.Items)
            {
                if (li.Tag is QUserSessionItem) activeCount++;
            }

            string warning = string.Format(
                "REMOTE COMPUTER RESTART\r\n\r\n" +
                "You are about to restart: {0}\r\n\r\n" +
                "SAFETY CHECK:\r\n" +
                "Detected {1} session(s) currently associated with this PC.\r\n" +
                "Rebooting will terminate work for ALL currently logged-in users.\r\n\r\n" +
                "Are you absolutely sure you want to restart {0}?",
                computer, activeCount);

            DialogResult confirm = MessageBox.Show(warning, "CONFIRM REMOTE COMPUTER REBOOT", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            _btnRebootComputer.Enabled = false;
            _statusLabel.Text = string.Format("Sending reboot command to {0}...", computer);

            ThreadPool.QueueUserWorkItem(state =>
            {
                string shutdownExe = ResolveSystemToolPath("shutdown.exe");
                string args = string.Format("/r /m \\\\{0} /t 10 /d p:4:1 /c \"Remote restart initiated by Account Lockout Helper.\"", computer);
                string stdout = "";
                string stderr = "";
                int exitCode = -1;
                bool timedOut = false;
                string err = null;

                try
                {
                    RunProcessWithTimeout(shutdownExe, args, 15000, out stdout, out stderr, out exitCode, out timedOut);
                }
                catch (Exception ex)
                {
                    err = ex.Message;
                }

                SafeBeginInvoke((Action)(() =>
                {
                    _btnRebootComputer.Enabled = !string.IsNullOrEmpty(_selectedComputer) && IsValidHostTarget(_selectedComputer) && !IsIpAddress(_selectedComputer);
                    if (err != null)
                    {
                        MessageBox.Show("Failed to dispatch reboot command: " + err, "Reboot Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return;
                    }
                    if (timedOut)
                    {
                        MessageBox.Show(string.Format("shutdown.exe timed out after 15 seconds targeting {0}.", computer), "Reboot Timeout", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    if (exitCode == 0)
                    {
                        MessageBox.Show(string.Format("Reboot command sent to {0} (10-second countdown initiated).", computer), "Reboot Dispatched", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        _lvSessions.Items.Clear();
                        _selectedSession = null;
                        _btnLogoffUser.Enabled = false;
                        _btnLogoffUser.Text = "LOG OFF USER SESSION";
                    }
                    else
                    {
                        string detail = !string.IsNullOrWhiteSpace(stderr) ? ("\r\n\r\n" + stderr.Trim()) : "";
                        if (usingCustomCreds)
                            detail += "\r\n\r\nNote: shutdown.exe uses the Windows process token. On a non-domain PC, launch with 'runas /netonly'.";
                        MessageBox.Show(string.Format("Shutdown command returned exit code {0}.{1}", exitCode, detail), "Notice", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }));
            });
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
            if (s.Equals("0x0", StringComparison.OrdinalIgnoreCase) || s.Equals("0", StringComparison.OrdinalIgnoreCase))
                return "0x0 (Validation Success)";
            if (s.Equals("0x17", StringComparison.OrdinalIgnoreCase) || s.Equals("23", StringComparison.OrdinalIgnoreCase))
                return "0x17 (Password Expired)";
            return s;
        }

        private static string GetNamedEventDataFromXml(string xml, string dataName)
        {
            if (string.IsNullOrEmpty(xml) || string.IsNullOrEmpty(dataName)) return null;
            try
            {
                string pattern = string.Format(@"<Data\s+[^>]*\bName\s*=\s*['""]{0}['""][^>]*>([^<]*)</Data>", Regex.Escape(dataName));
                Match m = Regex.Match(xml, pattern, RegexOptions.IgnoreCase);
                if (m.Success) return DecodeXmlEntities(m.Groups[1].Value).Trim();
            }
            catch { }
            return null;
        }

        private string GetNamedEventData(EventRecord record, string dataName)
        {
            if (record == null || string.IsNullOrEmpty(dataName)) return null;
            try
            {
                return GetNamedEventDataFromXml(record.ToXml(), dataName);
            }
            catch { }
            return null;
        }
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

        public PasswordPromptForm(string accountName) : this(accountName, false)
        {
        }

        public PasswordPromptForm(string accountName, bool darkMode)
        {
            this.Text = "Set New Password - " + accountName;
            this.Size = new Size(460, 235);
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Font = new Font("Segoe UI", 9F);

            Color bg = darkMode ? Color.FromArgb(15, 23, 42) : SystemColors.Control;
            Color fg = darkMode ? Color.FromArgb(241, 245, 249) : SystemColors.ControlText;
            Color inputBg = darkMode ? Color.FromArgb(30, 41, 59) : Color.White;
            Color btnBg = darkMode ? Color.FromArgb(51, 65, 85) : SystemColors.Control;

            this.BackColor = bg;
            this.ForeColor = fg;

            Label lbl = new Label();
            lbl.Text = string.Format("Enter the new password to set for '{0}':", accountName);
            lbl.Location = new Point(16, 16);
            lbl.AutoSize = true;
            lbl.ForeColor = fg;
            this.Controls.Add(lbl);

            _txtPassword = new TextBox();
            _txtPassword.Location = new Point(18, 44);
            _txtPassword.Size = new Size(408, 24);
            _txtPassword.UseSystemPasswordChar = true;
            _txtPassword.BackColor = inputBg;
            _txtPassword.ForeColor = fg;
            this.Controls.Add(_txtPassword);

            _chkShow = new CheckBox();
            _chkShow.Text = "Show password characters";
            _chkShow.Location = new Point(18, 76);
            _chkShow.AutoSize = true;
            _chkShow.ForeColor = fg;
            _chkShow.CheckedChanged += (s, e) => _txtPassword.UseSystemPasswordChar = !_chkShow.Checked;
            this.Controls.Add(_chkShow);

            _chkMustChange = new CheckBox();
            _chkMustChange.Text = "User must change password at next logon";
            _chkMustChange.Location = new Point(18, 104);
            _chkMustChange.AutoSize = true;
            _chkMustChange.Checked = true;
            _chkMustChange.ForeColor = fg;
            this.Controls.Add(_chkMustChange);

            Button btnOk = new Button();
            btnOk.Text = "OK";
            btnOk.DialogResult = DialogResult.OK;
            btnOk.Location = new Point(255, 145);
            btnOk.Size = new Size(80, 32);
            btnOk.BackColor = btnBg;
            btnOk.ForeColor = fg;
            this.Controls.Add(btnOk);

            Button btnCancel = new Button();
            btnCancel.Text = "Cancel";
            btnCancel.DialogResult = DialogResult.Cancel;
            btnCancel.Location = new Point(345, 145);
            btnCancel.Size = new Size(80, 32);
            btnCancel.BackColor = btnBg;
            btnCancel.ForeColor = fg;
            this.Controls.Add(btnCancel);

            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _txtPassword != null)
            {
                _txtPassword.Text = "";
            }
            base.Dispose(disposing);
        }
    }

    // -------------------------------------------------------------
    // DOMAIN & CREDENTIAL AUTHENTICATION DIALOG (NON-DOMAIN JOINED PCS)
    // -------------------------------------------------------------
    public class DomainCredentialsDialog : Form
    {
        private TextBox _txtDomain;
        private TextBox _txtUsername;
        private TextBox _txtPassword;
        private CheckBox _chkShowPassword;
        private CheckBox _chkUseIntegrated;
        private Button _btnConnect;
        private Button _btnCancel;

        public string DomainName { get { return _txtDomain.Text; } }
        public string Username { get { return _txtUsername.Text; } }
        public string Password { get { return _txtPassword.Text; } }
        public bool UseIntegratedAuth { get { return _chkUseIntegrated.Checked; } }

        public DomainCredentialsDialog(string initialDomain, string initialUsername, bool darkMode)
        {
            this.Text = "Switch Domain & Authentication Credentials";
            this.Size = new Size(520, 365);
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

            Panel contentPanel = new Panel();
            contentPanel.Location = new Point(14, 14);
            contentPanel.Size = new Size(476, 245);
            contentPanel.BackColor = surface;
            contentPanel.BorderStyle = BorderStyle.FixedSingle;

            Label lblHeader = new Label();
            lblHeader.Text = "Target Active Directory Domain & Authentication";
            lblHeader.Font = new Font("Segoe UI Semibold", 10F);
            lblHeader.ForeColor = textPrimary;
            lblHeader.Location = new Point(14, 12);
            lblHeader.AutoSize = true;
            contentPanel.Controls.Add(lblHeader);

            Label lblNote = new Label();
            lblNote.Text = "Specify a target domain or Domain Controller. Passwords are held\r\nin volatile memory only and are never saved to disk or registry.";
            lblNote.Font = new Font("Segoe UI", 8.5F);
            lblNote.ForeColor = textSecondary;
            lblNote.Location = new Point(15, 34);
            lblNote.AutoSize = true;
            contentPanel.Controls.Add(lblNote);

            Label lblDom = new Label();
            lblDom.Text = "Domain or DC (e.g. contoso.com or dc01.corp):";
            lblDom.Location = new Point(15, 74);
            lblDom.AutoSize = true;
            lblDom.ForeColor = textPrimary;
            contentPanel.Controls.Add(lblDom);

            _txtDomain = new TextBox();
            _txtDomain.Location = new Point(18, 95);
            _txtDomain.Size = new Size(438, 23);
            _txtDomain.Text = initialDomain ?? "";
            _txtDomain.BackColor = inputBg;
            _txtDomain.ForeColor = textPrimary;
            contentPanel.Controls.Add(_txtDomain);

            Label lblUser = new Label();
            lblUser.Text = "Username (e.g. admin_user or contoso\\admin_user):";
            lblUser.Location = new Point(15, 126);
            lblUser.AutoSize = true;
            lblUser.ForeColor = textPrimary;
            contentPanel.Controls.Add(lblUser);

            _txtUsername = new TextBox();
            _txtUsername.Location = new Point(18, 147);
            _txtUsername.Size = new Size(210, 23);
            _txtUsername.Text = initialUsername ?? "";
            _txtUsername.BackColor = inputBg;
            _txtUsername.ForeColor = textPrimary;
            contentPanel.Controls.Add(_txtUsername);

            Label lblPass = new Label();
            lblPass.Text = "Password:";
            lblPass.Location = new Point(243, 126);
            lblPass.AutoSize = true;
            lblPass.ForeColor = textPrimary;
            contentPanel.Controls.Add(lblPass);

            _txtPassword = new TextBox();
            _txtPassword.Location = new Point(246, 147);
            _txtPassword.Size = new Size(210, 23);
            _txtPassword.UseSystemPasswordChar = true;
            _txtPassword.BackColor = inputBg;
            _txtPassword.ForeColor = textPrimary;
            contentPanel.Controls.Add(_txtPassword);

            _chkShowPassword = new CheckBox();
            _chkShowPassword.Text = "Show password";
            _chkShowPassword.Location = new Point(246, 175);
            _chkShowPassword.AutoSize = true;
            _chkShowPassword.ForeColor = textSecondary;
            _chkShowPassword.CheckedChanged += (s, e) => _txtPassword.UseSystemPasswordChar = !_chkShowPassword.Checked;
            contentPanel.Controls.Add(_chkShowPassword);

            _chkUseIntegrated = new CheckBox();
            _chkUseIntegrated.Text = "Use local computer's joined domain & integrated credentials";
            _chkUseIntegrated.Location = new Point(18, 208);
            _chkUseIntegrated.AutoSize = true;
            _chkUseIntegrated.ForeColor = textPrimary;
            _chkUseIntegrated.CheckedChanged += (s, e) =>
            {
                bool custom = !_chkUseIntegrated.Checked;
                _txtDomain.Enabled = custom;
                _txtUsername.Enabled = custom;
                _txtPassword.Enabled = custom;
                _chkShowPassword.Enabled = custom;
            };
            contentPanel.Controls.Add(_chkUseIntegrated);

            this.Controls.Add(contentPanel);

            _btnConnect = new Button();
            _btnConnect.Text = "Connect & Scan";
            _btnConnect.DialogResult = DialogResult.OK;
            _btnConnect.Location = new Point(248, 275);
            _btnConnect.Size = new Size(125, 34);
            _btnConnect.BackColor = Color.FromArgb(37, 99, 235);
            _btnConnect.ForeColor = Color.White;
            _btnConnect.FlatStyle = FlatStyle.Flat;
            _btnConnect.FlatAppearance.BorderSize = 0;
            _btnConnect.Font = new Font("Segoe UI Semibold", 9F);
            _btnConnect.Cursor = Cursors.Hand;
            this.Controls.Add(_btnConnect);

            _btnCancel = new Button();
            _btnCancel.Text = "Cancel";
            _btnCancel.DialogResult = DialogResult.Cancel;
            _btnCancel.Location = new Point(380, 275);
            _btnCancel.Size = new Size(110, 34);
            _btnCancel.BackColor = btnBg;
            _btnCancel.ForeColor = textPrimary;
            _btnCancel.FlatStyle = FlatStyle.Flat;
            _btnCancel.FlatAppearance.BorderColor = btnBorder;
            _btnCancel.Font = new Font("Segoe UI Semibold", 9F);
            _btnCancel.Cursor = Cursors.Hand;
            this.Controls.Add(_btnCancel);

            this.AcceptButton = _btnConnect;
            this.CancelButton = _btnCancel;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _txtPassword != null)
            {
                _txtPassword.Text = "";
            }
            base.Dispose(disposing);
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
    // MINIMAL ZERO-DEPENDENCY JSON PARSER (C# 5, RFC 8259 SUBSET)
    // -------------------------------------------------------------
    internal class SimpleJsonParser
    {
        private readonly string _json;
        private int _pos;

        private SimpleJsonParser(string json)
        {
            _json = json ?? "";
            _pos = 0;
        }

        public static object Parse(string json)
        {
            SimpleJsonParser p = new SimpleJsonParser(json);
            p.SkipWhitespace();
            return p.ParseValue();
        }

        private void SkipWhitespace()
        {
            while (_pos < _json.Length)
            {
                char c = _json[_pos];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') _pos++;
                else break;
            }
        }

        private object ParseValue()
        {
            SkipWhitespace();
            if (_pos >= _json.Length) return null;
            char c = _json[_pos];
            if (c == '{') return ParseObject();
            if (c == '[') return ParseArray();
            if (c == '"') return ParseString();
            if (c == 't' && _json.Length - _pos >= 4 && _json.Substring(_pos, 4) == "true") { _pos += 4; return true; }
            if (c == 'f' && _json.Length - _pos >= 5 && _json.Substring(_pos, 5) == "false") { _pos += 5; return false; }
            if (c == 'n' && _json.Length - _pos >= 4 && _json.Substring(_pos, 4) == "null") { _pos += 4; return null; }
            return ParseNumber();
        }

        private Dictionary<string, object> ParseObject()
        {
            Dictionary<string, object> dict = new Dictionary<string, object>(StringComparer.Ordinal);
            _pos++; // '{'
            SkipWhitespace();
            if (_pos < _json.Length && _json[_pos] == '}') { _pos++; return dict; }

            while (_pos < _json.Length)
            {
                SkipWhitespace();
                if (_pos >= _json.Length || _json[_pos] != '"') break;
                string key = ParseString();
                SkipWhitespace();
                if (_pos < _json.Length && _json[_pos] == ':') _pos++;
                object val = ParseValue();
                dict[key] = val;
                SkipWhitespace();
                if (_pos < _json.Length && _json[_pos] == ',') { _pos++; continue; }
                if (_pos < _json.Length && _json[_pos] == '}') { _pos++; break; }
                break;
            }
            return dict;
        }

        private List<object> ParseArray()
        {
            List<object> list = new List<object>();
            _pos++; // '['
            SkipWhitespace();
            if (_pos < _json.Length && _json[_pos] == ']') { _pos++; return list; }

            while (_pos < _json.Length)
            {
                list.Add(ParseValue());
                SkipWhitespace();
                if (_pos < _json.Length && _json[_pos] == ',') { _pos++; continue; }
                if (_pos < _json.Length && _json[_pos] == ']') { _pos++; break; }
                break;
            }
            return list;
        }

        private string ParseString()
        {
            StringBuilder sb = new StringBuilder();
            _pos++; // opening '"'
            while (_pos < _json.Length)
            {
                char c = _json[_pos++];
                if (c == '"') break;
                if (c == '\\' && _pos < _json.Length)
                {
                    char esc = _json[_pos++];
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
                            if (_pos + 4 <= _json.Length)
                            {
                                string hex = _json.Substring(_pos, 4);
                                int code;
                                if (int.TryParse(hex, System.Globalization.NumberStyles.HexNumber, null, out code))
                                {
                                    sb.Append((char)code);
                                    _pos += 4;
                                }
                            }
                            break;
                        default:
                            sb.Append(esc);
                            break;
                    }
                }
                else
                {
                    sb.Append(c);
                }
            }
            return sb.ToString();
        }

        private object ParseNumber()
        {
            int start = _pos;
            while (_pos < _json.Length)
            {
                char c = _json[_pos];
                if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E')
                    _pos++;
                else
                    break;
            }
            string raw = _json.Substring(start, _pos - start);
            double d;
            if (double.TryParse(raw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out d))
                return d;
            return raw;
        }
    }

    // -------------------------------------------------------------
    // GITHUB APPLICATION UPDATER (VERIFIED RELEASE CHECK & RENAME SWAP)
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
        private string _expectedSha256 = null;
        private string _checksumFileUrl = null;
        private string _releaseAssetName = null;
        private string _releasePageUrl = null;
        private string _latestChangelog = null;
        private bool _canAutoInstall = false;
        private bool _isDownloading = false;
        private bool _darkMode;
        private Action<bool, string> _onCheckCompleted;

        public string Repository { get { return _txtRepo.Text.Trim(); } }

        public UpdateDialog(string currentVersion, string initialRepo, bool darkMode)
            : this(currentVersion, initialRepo, darkMode, null)
        {
        }

        public UpdateDialog(string currentVersion, string initialRepo, bool darkMode, Action<bool, string> onCheckCompleted)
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
            lblSub.Text = "Checks GitHub Releases over TLS 1.2/1.3. Installs only SHA-256 verified\r\nrelease binaries via atomic rename swap, or opens the release page.";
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
            _txtRepo.Text = MainForm.IsValidGitHubRepo(initialRepo) ? initialRepo.Trim() : "mkstewart88/AD-AccountLockoutHelper";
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
            _btnUpdate.Click += (s, e) => OnUpdateButtonClick();
            this.Controls.Add(_btnUpdate);

            _btnClose = new Button();
            _btnClose.Text = "Close";
            _btnClose.DialogResult = DialogResult.Cancel;
            _btnClose.Location = new Point(480, 390);
            _btnClose.Size = new Size(108, 34);
            _btnClose.BackColor = btnBg;
            _btnClose.ForeColor = textPrimary;
            _btnClose.FlatStyle = FlatStyle.Flat;
            _btnClose.FlatAppearance.BorderColor = btnBorder;
            _btnClose.Font = new Font("Segoe UI Semibold", 9F);
            _btnClose.Cursor = Cursors.Hand;
            this.Controls.Add(_btnClose);

            this.CancelButton = _btnClose;

            this.Shown += (s, e) => RunUpdateCheckAsync();
        }

        private void SafeBeginInvoke(Action action)
        {
            if (action == null || this.IsDisposed || !this.IsHandleCreated) return;
            try { this.BeginInvoke(action); }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        }

        private void AppendLog(string message, Color? color = null)
        {
            if (this.IsDisposed || !this.IsHandleCreated) return;
            if (this.InvokeRequired)
            {
                SafeBeginInvoke((Action)(() => AppendLog(message, color)));
                return;
            }

            Color prev = _rtbLog.SelectionColor;
            if (color.HasValue) _rtbLog.SelectionColor = color.Value;
            _rtbLog.AppendText(message + "\r\n");
            _rtbLog.SelectionColor = prev;
            _rtbLog.ScrollToCaret();
        }

        private static void ConfigureTls()
        {
            try
            {
                // TLS 1.2 (3072) | TLS 1.3 (12288) - no legacy TLS 1.0/1.1
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)(3072 | 12288);
            }
            catch
            {
                try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; } catch { }
            }
        }

        private static string GetDictString(Dictionary<string, object> dict, string key)
        {
            if (dict == null || !dict.ContainsKey(key) || dict[key] == null) return null;
            return dict[key] as string;
        }

        private static string ComputeFileSha256(string filePath)
        {
            using (FileStream fs = File.OpenRead(filePath))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++)
                {
                    sb.Append(hash[i].ToString("x2"));
                }
                return sb.ToString();
            }
        }

        private static string ExtractSha256Hex(string text, string assetName)
        {
            if (string.IsNullOrWhiteSpace(text)) return null;
            string[] lines = text.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                string trimmed = line.Trim();
                if (!string.IsNullOrEmpty(assetName) && trimmed.IndexOf(assetName, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Match m = Regex.Match(trimmed, @"\b([A-Fa-f0-9]{64})\b");
                    if (m.Success) return m.Groups[1].Value.ToLowerInvariant();
                }
            }
            if (lines.Length == 1)
            {
                Match single = Regex.Match(lines[0].Trim(), @"^(?:sha256:)?([A-Fa-f0-9]{64})\b", RegexOptions.IgnoreCase);
                if (single.Success) return single.Groups[1].Value.ToLowerInvariant();
            }
            return null;
        }

        private static bool HasPeHeader(string filePath)
        {
            try
            {
                using (FileStream fs = File.OpenRead(filePath))
                {
                    if (fs.Length < 10240) return false;
                    int b0 = fs.ReadByte();
                    int b1 = fs.ReadByte();
                    return b0 == 0x4D && b1 == 0x5A; // 'M', 'Z'
                }
            }
            catch
            {
                return false;
            }
        }

        private void ShowChangelogPopup()
        {
            try
            {
                string ver = _remoteVersion ?? _currentVersion;
                string notes = _latestChangelog;
                if (string.IsNullOrEmpty(notes))
                {
                    notes = string.Format("No release notes were published for version {0}.", ver);
                }

                using (ChangelogDialog dlg = new ChangelogDialog(ver, notes, _darkMode))
                {
                    dlg.ShowDialog(this);
                }
            }
            catch { }
        }

        private void OnUpdateButtonClick()
        {
            if (_canAutoInstall && !string.IsNullOrEmpty(_downloadUrl) && (!string.IsNullOrEmpty(_expectedSha256) || !string.IsNullOrEmpty(_checksumFileUrl)))
            {
                StartVerifiedBinaryUpdate();
            }
            else
            {
                OpenReleasePageInBrowser();
            }
        }

        private void OpenReleasePageInBrowser()
        {
            string repo = _txtRepo.Text.Trim();
            if (!MainForm.IsValidGitHubRepo(repo)) repo = "mkstewart88/AD-AccountLockoutHelper";
            string defaultUrl = string.Format("https://github.com/{0}/releases", repo);
            string targetUrl = defaultUrl;
            string expectedPrefix = string.Format("https://github.com/{0}/", repo);
            if (!string.IsNullOrEmpty(_releasePageUrl) && _releasePageUrl.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
            {
                targetUrl = _releasePageUrl;
            }

            try
            {
                Process.Start(new ProcessStartInfo(targetUrl) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                AppendLog("[ERROR] Could not open browser: " + ex.Message, Color.FromArgb(220, 38, 38));
            }
        }

        private void RunUpdateCheckAsync()
        {
            if (_isDownloading) return;

            string repo = _txtRepo.Text.Trim();
            if (string.IsNullOrEmpty(repo))
            {
                repo = "mkstewart88/AD-AccountLockoutHelper";
                _txtRepo.Text = repo;
            }

            if (!MainForm.IsValidGitHubRepo(repo))
            {
                _rtbLog.Clear();
                AppendLog("[ERROR] Repository must be in 'owner/repo' format (letters, numbers, '.', '_', '-').", Color.FromArgb(220, 38, 38));
                return;
            }

            _btnCheck.Enabled = false;
            _btnUpdate.Enabled = false;
            _canAutoInstall = false;
            _progressBar.Style = ProgressBarStyle.Marquee;
            _rtbLog.Clear();
            AppendLog("[CHECK] Contacting GitHub over TLS 1.2+...");

            ThreadPool.QueueUserWorkItem(state =>
            {
                string foundVer = null;
                string foundUrl = null;
                string foundSha256 = null;
                string foundChecksumUrl = null;
                string foundAssetName = null;
                string foundHtmlUrl = null;
                string releaseName = null;
                string releaseNotes = null;
                string logMessage = null;
                bool isNewer = false;

                try
                {
                    ConfigureTls();

                    string expectedDownloadPrefix = string.Format("https://github.com/{0}/releases/download/", repo);
                    string expectedHtmlPrefix = string.Format("https://github.com/{0}/", repo);

                    // 1. Check GitHub Releases API for this exact repository only
                    try
                    {
                        string apiUrl = string.Format("https://api.github.com/repos/{0}/releases/latest", repo);
                        using (WebClient wc = new WebClient())
                        {
                            wc.Encoding = Encoding.UTF8;
                            wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater/" + _currentVersion);
                            wc.Headers.Add("Accept", "application/vnd.github+json");
                            string json = wc.DownloadString(apiUrl);
                            Dictionary<string, object> root = SimpleJsonParser.Parse(json) as Dictionary<string, object>;
                            if (root != null)
                            {
                                string tag = GetDictString(root, "tag_name");
                                if (!string.IsNullOrEmpty(tag))
                                {
                                    foundVer = tag.Trim().TrimStart('v', 'V');
                                    releaseName = GetDictString(root, "name");
                                    releaseNotes = GetDictString(root, "body");
                                    string htmlUrl = GetDictString(root, "html_url");
                                    if (!string.IsNullOrEmpty(htmlUrl) && htmlUrl.StartsWith(expectedHtmlPrefix, StringComparison.OrdinalIgnoreCase))
                                    {
                                        foundHtmlUrl = htmlUrl;
                                    }

                                    if (root.ContainsKey("assets") && root["assets"] is List<object>)
                                    {
                                        List<object> assets = (List<object>)root["assets"];
                                        foreach (object assetObj in assets)
                                        {
                                            Dictionary<string, object> asset = assetObj as Dictionary<string, object>;
                                            if (asset == null) continue;
                                            string aName = GetDictString(asset, "name") ?? "";
                                            string aUrl = GetDictString(asset, "browser_download_url") ?? "";
                                            if (!aUrl.StartsWith(expectedDownloadPrefix, StringComparison.OrdinalIgnoreCase))
                                                continue;

                                            if (aName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                                            {
                                                // Edition-aware filter: skip MultiDomain binaries for the single-domain build
                                                if (aName.IndexOf("MultiDomain", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                                    aName.IndexOf("Multi-Domain", StringComparison.OrdinalIgnoreCase) >= 0)
                                                    continue;

                                                bool isPreferred = aName.Equals("AccountLockoutHelper.exe", StringComparison.OrdinalIgnoreCase);
                                                if (foundUrl == null || isPreferred)
                                                {
                                                    foundUrl = aUrl;
                                                    foundAssetName = aName;
                                                    foundSha256 = null;
                                                    string digest = GetDictString(asset, "digest");
                                                    if (!string.IsNullOrEmpty(digest) && digest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                                                    {
                                                        string hex = digest.Substring("sha256:".Length).Trim();
                                                        if (Regex.IsMatch(hex, @"^[A-Fa-f0-9]{64}$"))
                                                            foundSha256 = hex.ToLowerInvariant();
                                                    }
                                                }
                                            }
                                            else if (foundChecksumUrl == null &&
                                                     (aName.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase) ||
                                                      aName.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) ||
                                                      aName.Equals("SHA256SUMS", StringComparison.OrdinalIgnoreCase)))
                                            {
                                                foundChecksumUrl = aUrl;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    catch { }

                    // 2. Fallback: Check raw repository VERSION file (read-only check; does NOT download or compile source)
                    if (string.IsNullOrEmpty(foundVer))
                    {
                        string[] branches = new string[] { "main", "master" };
                        for (int i = 0; i < branches.Length && string.IsNullOrEmpty(foundVer); i++)
                        {
                            try
                            {
                                string rawUrl = string.Format("https://raw.githubusercontent.com/{0}/{1}/VERSION", repo, branches[i]);
                                using (WebClient wc = new WebClient())
                                {
                                    wc.Encoding = Encoding.UTF8;
                                    wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater/" + _currentVersion);
                                    string v = wc.DownloadString(rawUrl);
                                    if (!string.IsNullOrWhiteSpace(v))
                                    {
                                        foundVer = v.Trim().TrimStart('v', 'V');
                                    }
                                }
                            }
                            catch { }
                        }
                    }

                    // 3. Retrieve changelog notes from CHANGELOG.md if not present in release body
                    if (!string.IsNullOrEmpty(foundVer) && string.IsNullOrEmpty(releaseNotes))
                    {
                        string[] branches = new string[] { "main", "master" };
                        for (int i = 0; i < branches.Length && string.IsNullOrEmpty(releaseNotes); i++)
                        {
                            try
                            {
                                string changelogUrl = string.Format("https://raw.githubusercontent.com/{0}/{1}/CHANGELOG.md", repo, branches[i]);
                                using (WebClient cwc = new WebClient())
                                {
                                    cwc.Encoding = Encoding.UTF8;
                                    cwc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater/" + _currentVersion);
                                    string cl = cwc.DownloadString(changelogUrl);
                                    if (!string.IsNullOrWhiteSpace(cl))
                                    {
                                        Match cm = Regex.Match(cl, @"(##\s*\[" + Regex.Escape(foundVer) + @"\][\s\S]*?)(?=\n##\s*\[|\Z)");
                                        releaseNotes = cm.Success ? cm.Groups[1].Value.Trim() : cl.Trim();
                                    }
                                }
                            }
                            catch { }
                        }
                    }

                    if (!string.IsNullOrEmpty(foundVer))
                    {
                        isNewer = CompareVersions(foundVer, _currentVersion) > 0;
                    }
                    else
                    {
                        logMessage = "Could not retrieve a release or VERSION tag from https://github.com/" + repo + ".";
                    }
                }
                catch (Exception ex)
                {
                    logMessage = "Error contacting GitHub: " + ex.Message;
                }

                SafeBeginInvoke((Action)(() =>
                {
                    _progressBar.Style = ProgressBarStyle.Blocks;
                    _progressBar.Value = 0;
                    _btnCheck.Enabled = true;

                    if (!string.IsNullOrEmpty(foundVer))
                    {
                        _remoteVersion = foundVer;
                        _downloadUrl = foundUrl;
                        _expectedSha256 = foundSha256;
                        _checksumFileUrl = foundChecksumUrl;
                        _releaseAssetName = foundAssetName;
                        _releasePageUrl = foundHtmlUrl;
                        _latestChangelog = releaseNotes;
                        _btnViewChangelog.Visible = true;
                        if (_onCheckCompleted != null)
                        {
                            try { _onCheckCompleted(isNewer, foundVer); } catch { }
                        }

                        AppendLog(string.Format("[REPOSITORY] Target: https://github.com/{0}", repo));
                        AppendLog(string.Format("[STATUS] Installed Version: v{0}", _currentVersion));
                        AppendLog(string.Format("[STATUS] GitHub Latest Version: v{0}", foundVer));

                        if (!string.IsNullOrEmpty(releaseName))
                        {
                            AppendLog(string.Format("[RELEASE] {0}", releaseName), Color.FromArgb(37, 99, 235));
                        }

                        if (isNewer)
                        {
                            AppendLog(string.Format("\r\n>>> NEW VERSION AVAILABLE (v{0})! <<<", foundVer), Color.FromArgb(22, 163, 74));

                            bool hasVerifiedAsset = !string.IsNullOrEmpty(_downloadUrl) &&
                                (!string.IsNullOrEmpty(_expectedSha256) || !string.IsNullOrEmpty(_checksumFileUrl));

                            if (hasVerifiedAsset)
                            {
                                _canAutoInstall = true;
                                _btnUpdate.UseMnemonic = false;
                                _btnUpdate.Text = "Update & Restart";
                                _btnUpdate.Enabled = true;
                                AppendLog("Verified release binary with SHA-256 checksum found.");
                                AppendLog("Click 'Update & Restart' to download, verify, swap, and restart safely.");
                            }
                            else
                            {
                                _canAutoInstall = false;
                                _btnUpdate.UseMnemonic = false;
                                _btnUpdate.Text = "Open Release Page";
                                _btnUpdate.Enabled = true;
                                AppendLog("No SHA-256 verified .exe release asset was found for this version.");
                                AppendLog("For security, on-host source compilation is disabled.");
                                AppendLog("Click 'Open Release Page' to review and download the update from GitHub.");
                            }

                            ShowChangelogPopup();
                        }
                        else
                        {
                            AppendLog("\r\n[UP TO DATE] You are running the latest version of Account Lockout Helper.", Color.FromArgb(22, 163, 74));
                            AppendLog("Click 'View Changelog' to review changes.");
                            _canAutoInstall = false;
                            _btnUpdate.UseMnemonic = false;
                            _btnUpdate.Text = "Update & Restart";
                            _btnUpdate.Enabled = false;
                        }
                    }
                    else
                    {
                        AppendLog("[ERROR] " + (logMessage ?? "No release found on GitHub. Check repository name and connection."), Color.FromArgb(220, 38, 38));
                    }
                }));
            });
        }

        public static int CompareVersions(string v1, string v2)
        {
            try
            {
                string c1 = Regex.Replace(v1, @"[^\d\.]", "").Trim('.');
                string c2 = Regex.Replace(v2, @"[^\d\.]", "").Trim('.');
                Version ver1 = new Version(c1);
                Version ver2 = new Version(c2);
                return ver1.CompareTo(ver2);
            }
            catch
            {
                return string.Compare(v1, v2, StringComparison.OrdinalIgnoreCase);
            }
        }

        private void StartVerifiedBinaryUpdate()
        {
            if (_isDownloading) return;
            _isDownloading = true;
            _btnCheck.Enabled = false;
            _btnUpdate.Enabled = false;
            _btnClose.Enabled = false;
            _progressBar.Style = ProgressBarStyle.Marquee;

            string exeDownloadUrl = _downloadUrl;
            string expectedHash = _expectedSha256;
            string checksumUrl = _checksumFileUrl;
            string assetName = _releaseAssetName;
            string currentExePath = Application.ExecutablePath;
            string stagedExePath = currentExePath + ".update.tmp";
            string backupExePath = currentExePath + ".old";

            AppendLog("\r\n========================================================");
            AppendLog("[UPDATE] Starting verified release download...");

            ThreadPool.QueueUserWorkItem(state =>
            {
                string error = null;
                bool backupMoved = false;

                try
                {
                    ConfigureTls();

                    // 1. Resolve SHA-256 checksum from companion file if GitHub API digest wasn't present
                    if (string.IsNullOrEmpty(expectedHash) && !string.IsNullOrEmpty(checksumUrl))
                    {
                        AppendLog("[VERIFY] Downloading release SHA-256 checksum...");
                        using (WebClient cwc = new WebClient())
                        {
                            cwc.Encoding = Encoding.UTF8;
                            cwc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater/" + _currentVersion);
                            string checksumText = cwc.DownloadString(checksumUrl);
                            expectedHash = ExtractSha256Hex(checksumText, assetName);
                        }
                    }

                    if (string.IsNullOrEmpty(expectedHash) || !Regex.IsMatch(expectedHash, @"^[A-Fa-f0-9]{64}$"))
                    {
                        throw new Exception("A valid SHA-256 checksum could not be retrieved for this release. Update aborted.");
                    }

                    // 2. Download directly to sibling staging file (same volume for atomic rename swap)
                    if (File.Exists(stagedExePath))
                    {
                        try { File.Delete(stagedExePath); } catch { }
                    }

                    AppendLog("[DOWNLOAD] Downloading verified release binary...");
                    using (WebClient wc = new WebClient())
                    {
                        wc.Headers.Add("User-Agent", "AccountLockoutHelper-Updater/" + _currentVersion);
                        wc.DownloadFile(exeDownloadUrl, stagedExePath);
                    }

                    // 3. Validate PE header and SHA-256 checksum
                    if (!HasPeHeader(stagedExePath))
                    {
                        throw new Exception("Downloaded file is not a valid Windows executable (MZ header/size check failed).");
                    }

                    string actualHash = ComputeFileSha256(stagedExePath);
                    if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new Exception(string.Format("SHA-256 checksum mismatch!\r\nExpected: {0}\r\nActual:   {1}", expectedHash, actualHash));
                    }

                    AppendLog("[VERIFY] SHA-256 checksum verified: " + actualHash, Color.FromArgb(22, 163, 74));

                    // 4. In-process atomic rename swap (no cmd.exe, no batch script, no csc.exe)
                    if (File.Exists(backupExePath))
                    {
                        try { File.Delete(backupExePath); } catch { }
                    }

                    AppendLog("[SWAP] Swapping executable in place...");
                    File.Move(currentExePath, backupExePath);
                    backupMoved = true;
                    File.Move(stagedExePath, currentExePath);

                    AppendLog("[RESTART] Launching updated application...", Color.FromArgb(22, 163, 74));
                    Process.Start(new ProcessStartInfo(currentExePath) { UseShellExecute = true });

                    SafeBeginInvoke((Action)(() =>
                    {
                        Application.Exit();
                    }));
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    if (backupMoved && !File.Exists(currentExePath) && File.Exists(backupExePath))
                    {
                        try { File.Move(backupExePath, currentExePath); } catch { }
                    }
                    if (File.Exists(stagedExePath))
                    {
                        try { File.Delete(stagedExePath); } catch { }
                    }

                    SafeBeginInvoke((Action)(() =>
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
