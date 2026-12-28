using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Theo Security")]
[assembly: AssemblyProduct("Theo Security")]
[assembly: AssemblyCompany("Learnfromfail")]
[assembly: AssemblyVersion("2.0.2.0")]
[assembly: AssemblyFileVersion("2.0.2.0")]

namespace TheoSecurity
{
    public static class Program
    {
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool SetProcessDPIAware();

        static void Crash(Exception e)
        {
            try { Core.Log("Crash: " + e); } catch (Exception) { }
            MessageBox.Show("Theo Security hit a problem:\n\n" + e.GetBaseException().Message, "Theo Security", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        [STAThread]
        static void Main(string[] args)
        {
            // Used by setup: proves the app and its runtime load, then exits without opening anything.
            if (args.Contains("--selftest"))
            {
                try
                {
                    Core.Init(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
                    Environment.Exit(0);
                }
                catch (Exception) { Environment.Exit(1); }
            }

            bool first;
            using (var show = new EventWaitHandle(false, EventResetMode.AutoReset, "Local\\Learnfromfail.TheoSecurity.Show"))
            using (new Mutex(true, "Local\\Learnfromfail.TheoSecurity", out first))
            {
                if (!first) { show.Set(); return; } // already running: ask it to open its window
                try { SetProcessDPIAware(); } catch (Exception) { } // sharp text on scaled screens
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                // Never fail silently: say what went wrong and record it.
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += (s, e) => Crash(e.Exception);
                try
                {
                    Core.Init(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
                    var form = new MainForm(args.Contains("--tray"));
                    ThreadPool.RegisterWaitForSingleObject(show, (s, t) => form.Post(form.Reveal), null, -1, false);
                    Application.Run(form);
                }
                catch (Exception e) { Crash(e); }
            }
        }
    }

    public class MainForm : Form
    {
        static readonly Color Bg = Color.FromArgb(244, 247, 246), Side = Color.FromArgb(16, 34, 29), Green = Color.FromArgb(22, 160, 96),
            Amber = Color.FromArgb(214, 126, 20), Ink = Color.FromArgb(25, 38, 34), Muted = Color.FromArgb(103, 122, 115);
        const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run", AppKey = @"Software\Learnfromfail\TheoSecurity";

        readonly Shield shield = new Shield();
        readonly NotifyIcon tray = new NotifyIcon();
        readonly Panel content = new Panel { Dock = DockStyle.Fill, Padding = new Padding(28, 20, 28, 20) };
        readonly List<Panel> pages = new List<Panel>();
        readonly List<Button> nav = new List<Button>(), jobButtons = new List<Button>();
        readonly ListView results = List("Severity|90", "File|460", "Reason|260"), quar = List("Date|130", "Original location|450", "Reason|240"), startup = List("Name|200", "Command|440", "Where|150");
        readonly ProgressBar progress = new ProgressBar { Dock = DockStyle.Bottom, Height = 6, Style = ProgressBarStyle.Marquee, Visible = false };
        readonly Label status = MkText("Ready.", 9, Muted), heroTitle = MkText("", 20, Color.White), heroSub = MkText("", 10, Color.White), dbInfo = MkText("", 10, Muted);
        readonly Panel hero = new Panel { Dock = DockStyle.Top, Height = 130 };
        Button shieldButton, cancelButton;
        volatile bool cancel;
        bool busy, quitting, startHidden;

        public MainForm(bool hidden)
        {
            startHidden = hidden;
            Text = "Theo Security";
            Font = new Font("Segoe UI", 10);
            BackColor = Bg;
            ForeColor = Ink;
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(1060, 660);
            MinimumSize = new Size(920, 580);
            StartPosition = FormStartPosition.CenterScreen;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch (Exception) { Icon = SystemIcons.Shield; }

            var side = new Panel { Dock = DockStyle.Left, Width = 200, BackColor = Side };
            var foot = MkText("Learnfromfail\nNo ads. No tracking.\nv" + Core.Version, 9, Color.FromArgb(150, 180, 168));
            foot.Dock = DockStyle.Bottom; foot.Height = 80; foot.Padding = new Padding(20, 0, 0, 0);
            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 36 };
            status.Dock = DockStyle.Fill; status.TextAlign = ContentAlignment.MiddleLeft; status.AutoEllipsis = true; status.Padding = new Padding(28, 0, 0, 0);
            cancelButton = Button("Cancel", false, () => cancel = true);
            cancelButton.Dock = DockStyle.Right; cancelButton.Visible = false;
            bottom.Controls.Add(status); bottom.Controls.Add(cancelButton);

            var main = new Panel { Dock = DockStyle.Fill };
            main.Controls.Add(content); main.Controls.Add(progress); main.Controls.Add(bottom);
            Controls.Add(main); Controls.Add(side);

            BuildHome(); BuildScan(); BuildQuarantine(); BuildTools(); BuildSettings();
            var names = new[] { "Home", "Scan", "Quarantine", "Tools", "Settings" };
            for (int i = names.Length - 1; i >= 0; i--)
            {
                int index = i;
                var b = new Button { Text = "   " + names[i], Dock = DockStyle.Top, Height = 48, FlatStyle = FlatStyle.Flat, ForeColor = Color.White, TextAlign = ContentAlignment.MiddleLeft, BackColor = Side, Font = new Font("Segoe UI", 11) };
                b.FlatAppearance.BorderSize = 0;
                b.Click += (s, e) => Show(index);
                side.Controls.Add(b);
                nav.Insert(0, b);
            }
            var brand = MkText("Theo Security", 15, Color.White);
            brand.Dock = DockStyle.Top; brand.Height = 80; brand.TextAlign = ContentAlignment.MiddleCenter;
            side.Controls.Add(brand); side.Controls.Add(foot);
            Show(0);

            tray.Icon = Icon; tray.Text = "Theo Security"; tray.Visible = true;
            tray.ContextMenu = new ContextMenu(new[] {
                new MenuItem("Open", (s, e) => Reveal()),
                new MenuItem("Quick scan", (s, e) => { Reveal(); QuickScan(); }),
                new MenuItem("Exit (stops protection)", (s, e) => { quitting = true; Close(); Application.Exit(); }) });
            tray.DoubleClick += (s, e) => Reveal();
            tray.BalloonTipClicked += (s, e) => { Reveal(); Show(2); };
            shield.Detected += (f, removed) => Post(() =>
            {
                tray.ShowBalloonTip(8000, removed ? "Threat quarantined" : "Suspicious file found", f.Path + "\n" + f.Reason, ToolTipIcon.Warning);
                status.Text = (removed ? "Quarantined: " : "Check this file: ") + f.Path;
                AddResult(f, removed);
                RefreshQuarantine();
            });
            var handle = Handle; // lets background events arrive while hidden in the tray
            SetProtection(Setting("Protection", 1) == 1);
            RefreshQuarantine(); RefreshStartup(); RefreshHome();
        }

        protected override void SetVisibleCore(bool value)
        {
            if (startHidden) { startHidden = false; value = false; }
            base.SetVisibleCore(value);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!quitting && e.CloseReason == CloseReason.UserClosing && shield.Running)
            {
                e.Cancel = true;
                Hide();
                tray.ShowBalloonTip(4000, "Still protecting you", "Theo Security is running near the clock.", ToolTipIcon.Info);
                return;
            }
            cancel = true;
            shield.Dispose();
            tray.Visible = false;
            tray.Dispose();
            base.OnFormClosing(e);
        }

        internal void Reveal() { Show(); WindowState = FormWindowState.Normal; Activate(); }
        internal void Post(Action a) { try { if (!IsDisposed) BeginInvoke(a); } catch (InvalidOperationException) { } }

        // ---------- small control helpers ----------
        static Label MkText(string text, float size, Color color)
        {
            return new Label { Text = text, AutoSize = false, Font = new Font("Segoe UI", size), ForeColor = color, BackColor = Color.Transparent };
        }

        Button Button(string text, bool primary, Action click)
        {
            var b = new Button { Text = text, AutoSize = true, MinimumSize = new Size(120, 36), FlatStyle = FlatStyle.Flat, BackColor = primary ? Green : Color.White, ForeColor = primary ? Color.White : Ink, Margin = new Padding(0, 0, 10, 8), UseMnemonic = false };
            b.FlatAppearance.BorderColor = primary ? Green : Color.FromArgb(206, 218, 213);
            b.Click += (s, e) => click();
            return b;
        }

        static ListView List(params string[] columns)
        {
            var l = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, BorderStyle = BorderStyle.None, BackColor = Color.White, HideSelection = false, ShowItemToolTips = true };
            foreach (var c in columns) l.Columns.Add(c.Split('|')[0], int.Parse(c.Split('|')[1]));
            return l;
        }

        static FlowLayoutPanel Row(params Control[] controls)
        {
            var row = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 6, 0, 6) };
            row.Controls.AddRange(controls);
            return row;
        }

        // Controls are added top to bottom; a ListView takes the remaining space.
        Panel Page(string title, params Control[] controls)
        {
            var page = new Panel { Dock = DockStyle.Fill, Visible = false };
            var heading = MkText(title, 18, Ink);
            heading.Dock = DockStyle.Top; heading.Height = 48;
            foreach (var c in controls.Reverse()) { page.Controls.Add(c); }
            page.Controls.Add(heading);
            var list = controls.OfType<ListView>().FirstOrDefault();
            if (list != null) list.BringToFront();
            pages.Add(page);
            content.Controls.Add(page);
            return page;
        }

        static Label Note(Label l, int height) { l.Dock = DockStyle.Top; l.Height = height; return l; }
        static Label Note(string text, int height) { return Note(MkText(text, 10, Muted), height); }

        void Show(int index)
        {
            for (int i = 0; i < pages.Count; i++)
            {
                pages[i].Visible = i == index;
                nav[i].BackColor = i == index ? Green : Side;
            }
        }

        // ---------- pages ----------
        void BuildHome()
        {
            heroTitle.SetBounds(24, 24, 700, 44);
            heroSub.SetBounds(26, 74, 700, 40);
            hero.Controls.Add(heroTitle); hero.Controls.Add(heroSub);
            var quick = Button("Quick scan", true, QuickScan);
            var full = Button("Full scan", false, FullScan);
            var update = Button("Update database", false, UpdateDb);
            jobButtons.AddRange(new[] { quick, full, update });
            shieldButton = Button("", false, () => { SetProtection(!shield.Running); SaveSetting("Protection", shield.Running ? 1 : 0); });
            Page("Home", hero, Row(quick, full, update, shieldButton), Note(dbInfo, 30),
                Note("Real-time protection checks new files in Downloads, Desktop, Documents, Temp and Startup, and programs as they start. " +
                     "It reacts just after a file appears or runs, so keep your main antivirus on.", 70));
        }

        void RefreshHome()
        {
            bool on = shield.Running;
            hero.BackColor = on ? Green : Amber;
            heroTitle.Text = on ? "Real-time protection is on" : "Real-time protection is off";
            heroSub.Text = on ? "Watching new files and new programs." : "New files are not being checked.";
            shieldButton.Text = on ? "Turn protection off" : "Turn protection on";
            dbInfo.Text = "Signatures: " + Core.SignatureCount + "   |   Updated: " + Core.LastUpdate + "   |   Windows antivirus engine: " + (Amsi.Available ? "connected" : "not available");
        }

        void SetProtection(bool on)
        {
            if (on) shield.Start(WatchFolders(), true); else shield.Dispose();
            RefreshHome();
        }

        void BuildScan()
        {
            var buttons = new[] { Button("Quick scan", true, QuickScan), Button("Full scan", false, FullScan),
                Button("Scan folder...", false, () => { using (var d = new FolderBrowserDialog()) if (d.ShowDialog() == DialogResult.OK) Scan(new[] { d.SelectedPath }); }),
                Button("Scan file...", false, () => { using (var d = new OpenFileDialog()) if (d.ShowDialog() == DialogResult.OK) Scan(new[] { d.FileName }); }),
                Button("Quarantine selected", false, QuarantineSelected) };
            jobButtons.AddRange(buttons);
            Page("Scan", Row(buttons), results);
        }

        void BuildQuarantine()
        {
            Page("Quarantine", Row(
                Button("Restore", false, () => QuarAction("Restore only files you are sure are safe. Restored files are trusted and will not be flagged again. Continue?", s => Core.Restore(s))),
                Button("Delete forever", false, () => QuarAction("Delete forever? This cannot be undone.", Core.Purge)),
                Button("Report false positive", false, ReportFalsePositive))), quar);
        }

        void BuildTools()
        {
            var clean = Button("Clean temporary files", false, Cleanup);
            var shred = Button("Shred a file...", false, ShredFile);
            jobButtons.AddRange(new[] { clean, shred });
            Page("Tools", Row(clean, shred, Button("Refresh startup list", false, RefreshStartup), Button("Manage startup apps", false, () => Open("ms-settings:startupapps"))),
                Note("Cleaning removes Temp files older than 24 hours, after you confirm. Shredding overwrites a file before deleting it; on SSDs, copies can survive.\n\nPrograms that start with Windows:", 80), startup);
        }

        void BuildSettings()
        {
            var auto = new CheckBox { Text = "Start with Windows (in the tray)", AutoSize = true, Checked = AutoStart };
            auto.CheckedChanged += (s, e) => AutoStart = auto.Checked;
            Page("Settings", Row(auto), Row(Button("Open data folder", false, () => Open(Core.DataDir)), Button("View log", false, () => Open(Core.LogFile))),
                Note("Privacy\nTheo Security has no ads, accounts or telemetry, and never uploads your files itself. It connects to the internet only when you press Update database. " +
                     "Its second opinion comes from the antivirus built into Windows, which follows your Windows Security settings.", 110));
        }

        // ---------- settings ----------
        static int Setting(string name, int fallback)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(AppKey)) return k == null ? fallback : (int)k.GetValue(name, fallback);
        }
        static void SaveSetting(string name, int value)
        {
            using (var k = Registry.CurrentUser.CreateSubKey(AppKey)) k.SetValue(name, value);
        }
        static bool AutoStart
        {
            get { using (var k = Registry.CurrentUser.OpenSubKey(RunKey)) return k != null && k.GetValue("TheoSecurity") != null; }
            set
            {
                using (var k = Registry.CurrentUser.CreateSubKey(RunKey))
                    if (value) k.SetValue("TheoSecurity", "\"" + Application.ExecutablePath + "\" --tray"); else k.DeleteValue("TheoSecurity", false);
            }
        }

        static void Open(string target)
        {
            try { Process.Start(target); }
            catch (Exception e) { MessageBox.Show(e.Message, "Theo Security"); }
        }

        static string Folder(Environment.SpecialFolder f) { return Environment.GetFolderPath(f); }
        static IEnumerable<string> WatchFolders()
        {
            var profile = Folder(Environment.SpecialFolder.UserProfile);
            return new[] { Path.Combine(profile, "Downloads"), Folder(Environment.SpecialFolder.DesktopDirectory), Folder(Environment.SpecialFolder.MyDocuments),
                Path.GetTempPath(), Folder(Environment.SpecialFolder.Startup), Folder(Environment.SpecialFolder.CommonStartup) }
                .Where(p => !string.IsNullOrEmpty(p) && Directory.Exists(p)).Distinct(StringComparer.OrdinalIgnoreCase);
        }

        // ---------- background jobs ----------
        void RunJob(string message, Func<string> work, Action after)
        {
            if (busy) return;
            busy = true; cancel = false;
            foreach (var b in jobButtons) b.Enabled = false;
            progress.Visible = true; status.Text = message;
            new Thread(() =>
            {
                string outcome;
                try { outcome = work(); }
                catch (Exception e) { outcome = "That did not finish: " + e.Message; }
                Core.Log(outcome);
                Post(() =>
                {
                    busy = false;
                    foreach (var b in jobButtons) b.Enabled = true;
                    progress.Visible = false; cancelButton.Visible = false;
                    status.Text = outcome;
                    if (after != null) after();
                });
            }) { IsBackground = true }.Start();
        }

        void QuickScan()
        {
            Scan(WatchFolders().ToArray());
        }

        void FullScan()
        {
            if (Confirm("Scan all internal drives? This can take hours."))
                Scan(DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName).ToArray());
        }

        void Scan(string[] targets)
        {
            if (busy) return;
            Show(1);
            results.Items.Clear();
            RunJob("Scanning...", () =>
            {
                int scanned = 0, flagged = 0, unread = 0;
                var clock = Stopwatch.StartNew();
                foreach (var path in targets.SelectMany(t => Core.Walk(t, () => cancel)))
                {
                    if (cancel) break;
                    try
                    {
                        var f = Core.Check(path, () => cancel);
                        scanned++;
                        if (f != null) { flagged++; Post(() => AddResult(f, false)); }
                    }
                    catch (IOException) { unread++; }
                    catch (UnauthorizedAccessException) { unread++; }
                    catch (ArgumentException) { unread++; }
                    catch (NotSupportedException) { unread++; }
                    if (clock.ElapsedMilliseconds > 150) { clock.Restart(); var p = path; Post(() => { if (busy) status.Text = "Scanning " + p; }); }
                }
                return (cancel ? "Scan cancelled: " : "Scan done: ") + scanned + " files, " + flagged + " flagged, " + unread + " unreadable.";
            }, null);
            cancelButton.Visible = true;
        }

        void UpdateDb()
        {
            if (busy || !Confirm("Connect to the internet and download the database?\n\n" + Core.SignatureUrl)) return;
            RunJob("Updating database...", () => "Database updated: " + Core.UpdateDatabase() + " signatures.", RefreshHome);
        }

        void AddResult(Finding f, bool removed)
        {
            var item = new ListViewItem(new[] { removed ? "Removed" : f.Severity, f.Path, f.Reason }) { Tag = f, ToolTipText = f.Path };
            item.ForeColor = removed ? Muted : f.High ? Color.FromArgb(190, 40, 40) : Amber;
            results.Items.Add(item);
        }

        bool Confirm(string question)
        {
            return MessageBox.Show(this, question, "Theo Security", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
        }

        void Apply(ListView list, string verb, Action<ListViewItem> action)
        {
            int done = 0;
            var errors = new List<string>();
            foreach (var item in list.SelectedItems.Cast<ListViewItem>().ToList())
            {
                try { action(item); item.Remove(); done++; }
                catch (Exception e) { errors.Add(e.Message); }
            }
            status.Text = verb + " " + done + " file(s).";
            if (errors.Count > 0) MessageBox.Show(this, string.Join("\n", errors.Take(5).ToArray()), "Theo Security");
        }

        void QuarantineSelected()
        {
            int n = results.SelectedItems.Count;
            if (n == 0 || !Confirm("Quarantine " + n + " file(s)? You can restore them later.")) return;
            Apply(results, "Quarantined", i => { var f = (Finding)i.Tag; Core.Quarantine(f.Path, f.Reason); });
            RefreshQuarantine();
        }

        void QuarAction(string question, Action<string> action)
        {
            if (quar.SelectedItems.Count == 0 || !Confirm(question)) return;
            Apply(quar, "Processed", i => action((string)i.Tag));
        }

        void ReportFalsePositive()
        {
            if (quar.SelectedItems.Count == 0)
            {
                MessageBox.Show(this, "Select a quarantined file first.", "Theo Security");
                return;
            }
            if (quar.SelectedItems.Count != 1)
            {
                MessageBox.Show(this, "Select one quarantined file to report.", "Theo Security");
                return;
            }

            using (var dialog = new Form())
            using (var label = new Label { Text = "Optional context (how is this file known to be safe?):", Dock = DockStyle.Top, Height = 32 })
            using (var text = new TextBox { Dock = DockStyle.Fill, Multiline = true, ScrollBars = ScrollBars.Vertical })
            using (var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44 })
            {
                dialog.Text = "Report false positive";
                dialog.ClientSize = new Size(560, 220);
                dialog.StartPosition = FormStartPosition.CenterParent;
                dialog.FormBorderStyle = FormBorderStyle.FixedDialog;
                dialog.MaximizeBox = false;
                dialog.MinimizeBox = false;
                var save = new Button { Text = "Save and open GitHub", DialogResult = DialogResult.OK, Width = 170 };
                var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
                buttons.Controls.Add(save);
                buttons.Controls.Add(cancel);
                dialog.Controls.Add(text);
                dialog.Controls.Add(label);
                dialog.Controls.Add(buttons);
                dialog.AcceptButton = save;
                dialog.CancelButton = cancel;
                if (dialog.ShowDialog(this) != DialogResult.OK) return;

                string stored = (string)quar.SelectedItems[0].Tag;
                try
                {
                    string report = Core.ReportFalsePositive(stored, text.Text);
                    Core.OpenFalsePositiveIssue(stored, text.Text);
                    status.Text = "False-positive report saved locally: " + report;
                    MessageBox.Show(this,
                        "The report was saved locally. GitHub is open for your review.\nNothing was uploaded automatically.",
                        "Theo Security");
                }
                catch (Exception e)
                {
                    MessageBox.Show(this, "Could not create the report:\n" + e.Message, "Theo Security",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        void RefreshQuarantine()
        {
            quar.Items.Clear();
            try
            {
                foreach (var q in Core.Quarantined()) quar.Items.Add(new ListViewItem(new[] { q.time, q.original, q.reason }) { Tag = q.quarantined, ToolTipText = q.original });
            }
            catch (Exception e) { status.Text = "Could not read the quarantine list: " + e.Message; }
        }

        void Cleanup()
        {
            List<FileInfo> files = null;
            var temp = Path.GetTempPath();
            RunJob("Looking for temporary files...", () =>
            {
                files = Core.OldTempFiles(temp, TimeSpan.FromHours(24));
                return "Found " + files.Count + " old temporary files.";
            }, () =>
            {
                if (files == null || files.Count == 0) return;
                double mb = files.Sum(f => f.Length) / 1048576.0;
                if (!Confirm("Permanently delete " + files.Count + " files (" + mb.ToString("0.0") + " MB) from\n" + temp + "?")) return;
                RunJob("Cleaning...", () =>
                {
                    int count = 0;
                    foreach (var f in files)
                        try { f.Delete(); count++; }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                    return "Removed " + count + " temporary files. Files in use were left alone.";
                }, null);
            });
        }

        void ShredFile()
        {
            using (var d = new OpenFileDialog { Title = "Choose a file to destroy", DereferenceLinks = false })
            {
                if (d.ShowDialog() != DialogResult.OK) return;
                var path = d.FileName;
                if (Confirm("Destroy this file permanently? It cannot be recovered or restored.\n\n" + path))
                    RunJob("Shredding...", () => { Core.Shred(path); return "Shredded " + path; }, null);
            }
        }

        void RefreshStartup()
        {
            startup.Items.Clear();
            foreach (var source in new[] { Tuple.Create(Registry.CurrentUser, "This user"), Tuple.Create(Registry.LocalMachine, "All users") })
                using (var k = source.Item1.OpenSubKey(RunKey))
                    if (k != null)
                        foreach (var name in k.GetValueNames())
                            startup.Items.Add(new ListViewItem(new[] { name, Convert.ToString(k.GetValue(name)), source.Item2 }));
            foreach (var dir in new[] { Folder(Environment.SpecialFolder.Startup), Folder(Environment.SpecialFolder.CommonStartup) })
                if (Directory.Exists(dir))
                    foreach (var f in Directory.GetFiles(dir))
                        if (!f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase))
                            startup.Items.Add(new ListViewItem(new[] { Path.GetFileNameWithoutExtension(f), f, "Startup folder" }));
        }
    }
}
