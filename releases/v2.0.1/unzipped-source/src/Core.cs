// Theo Security core: signatures, scanning, quarantine, cleanup.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace TheoSecurity
{
    public class Finding
    {
        public string Path, Severity, Reason;
        public bool High { get { return Severity == "High"; } }
    }

    // Field names match the JSON written by version 1.1 (Python), so old entries keep working.
    public class QuarItem
    {
        public string original, quarantined, time, reason;
        public bool encoded;
    }

    public class FalsePositiveReport
    {
        public string sha256, detection, fileName, context, appVersion, osName;
        public long fileSize;
    }

    // Windows Antimalware Scan Interface: asks the installed antivirus (e.g. Defender) for a verdict.
    public static class Amsi
    {
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiInitialize(string app, out IntPtr ctx);
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiScanBuffer(IntPtr ctx, byte[] buf, uint len, string name, IntPtr session, out int result);
        static IntPtr ctx;
        public static bool Available;
        static Amsi()
        {
            try { Available = AmsiInitialize("Theo Security", out ctx) == 0; }
            catch (Exception) { Available = false; }
        }
        public static bool IsMalware(byte[] data, string name)
        {
            if (!Available || data.Length == 0) return false;
            try
            {
                int result;
                return AmsiScanBuffer(ctx, data, (uint)data.Length, name, IntPtr.Zero, out result) == 0 && result >= 32768;
            }
            catch (Exception) { return false; }
        }
    }

    public static class Core
    {
        public const string Version = "2.0.2";
        public const string SignatureUrl = "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt";
        public const string EicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        const long MaxFileSize = 500L * 1024 * 1024, AmsiLimit = 20L * 1024 * 1024;

        public static string DataDir, QuarDir, SigFile, IndexFile, LogFile, AllowFile, ReportDir;
        static volatile Dictionary<string, string> sigs = new Dictionary<string, string>();
        static readonly object quarLock = new object(), logLock = new object();

        static readonly HashSet<string> Risky = Set(".exe .scr .bat .cmd .vbs .js .jse .wsf .ps1 .msi .com .pif .hta .jar .lnk .dll");
        static readonly HashSet<string> Decoy = Set(".pdf .doc .docx .xls .xlsx .jpg .jpeg .png .txt .zip .rtf .mp3 .mp4");
        static HashSet<string> Set(string s) { return new HashSet<string>(s.Split(' '), StringComparer.OrdinalIgnoreCase); }
        public static bool IsRisky(string path) { try { return Risky.Contains(Path.GetExtension(path)); } catch (ArgumentException) { return false; } }

        public static void Init(string baseDir)
        {
            DataDir = Path.Combine(Path.Combine(baseDir, "Learnfromfail"), "TheoSecurity");
            QuarDir = Path.Combine(DataDir, "quarantine");
            SigFile = Path.Combine(DataDir, "signatures.sha256.txt");
            IndexFile = Path.Combine(DataDir, "quarantine_index.json");
            AllowFile = Path.Combine(DataDir, "allowed.txt");
            LogFile = Path.Combine(Path.Combine(DataDir, "logs"), "scan.log");
            ReportDir = Path.Combine(DataDir, "false-positive-reports");
            Directory.CreateDirectory(QuarDir);
            Directory.CreateDirectory(Path.GetDirectoryName(LogFile));
            Directory.CreateDirectory(ReportDir);
            LoadSignatures();
        }

        public static void Log(string msg)
        {
            lock (logLock)
                try { File.AppendAllText(LogFile, "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + msg + Environment.NewLine); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
        }

        static void WriteAtomic(string path, string text)
        {
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, text, new UTF8Encoding(false));
            if (File.Exists(path)) File.Replace(tmp, path, null); else File.Move(tmp, path);
        }

        // ---------- signatures ----------
        public static Dictionary<string, string> Parse(string text)
        {
            var d = new Dictionary<string, string>();
            foreach (var raw in text.Split('\n'))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                var parts = line.Split(new[] { ';' }, 2);
                var hash = parts[0].Trim().ToLowerInvariant();
                if ((hash.Length == 32 || hash.Length == 40 || hash.Length == 64) && hash.All(Uri.IsHexDigit))
                    d[hash] = parts.Length > 1 && parts[1].Trim().Length > 0 ? parts[1].Trim() : "Known threat";
            }
            return d;
        }

        public static void LoadSignatures()
        {
            var d = new Dictionary<string, string>();
            try { if (File.Exists(SigFile)) d = Parse(File.ReadAllText(SigFile)); }
            catch (IOException e) { Log("Could not read database: " + e.Message); }
            d[EicarSha256] = "EICAR test file";
            sigs = d;
        }

        public static int SignatureCount { get { return sigs.Count; } }
        public static string LastUpdate { get { return File.Exists(SigFile) ? File.GetLastWriteTime(SigFile).ToString("d MMM yyyy") : "never"; } }

        public static int SaveDatabase(string text)
        {
            var d = Parse(text);
            if (d.Count < 1000) throw new InvalidDataException("The download looks incomplete. The old database was kept.");
            var sb = new StringBuilder("# Neo23x0 signature-base, Detection Rule License 1.1\n# " + SignatureUrl + "\n");
            foreach (var p in d) sb.Append(p.Key).Append(';').Append(p.Value).Append('\n');
            WriteAtomic(SigFile, sb.ToString());
            LoadSignatures();
            return SignatureCount;
        }

        // The only code in the app that uses the network.
        public static int UpdateDatabase()
        {
            ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; // TLS 1.2
            using (var web = new WebClient())
            {
                web.Headers.Add("User-Agent", "TheoSecurity/" + Version);
                return SaveDatabase(web.DownloadString(SignatureUrl));
            }
        }

        // ---------- scanning ----------
        static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }

        // Files the user restored are trusted by content, so they are not caught again.
        static bool IsAllowed(string sha256)
        {
            lock (quarLock) return File.Exists(AllowFile) && File.ReadAllLines(AllowFile).Contains(sha256);
        }

        // Returns null when clean. Throws IOException/UnauthorizedAccessException if unreadable.
        public static Finding Check(string path, Func<bool> cancelled)
        {
            var info = new FileInfo(path);
            if (info.Length > MaxFileSize) return null;
            string match = null;
            MemoryStream copy = info.Length <= AmsiLimit && IsRisky(path) && Amsi.Available ? new MemoryStream() : null;
            using (var md5 = MD5.Create()) using (var sha1 = SHA1.Create()) using (var sha256 = SHA256.Create())
            {
                var all = new HashAlgorithm[] { md5, sha1, sha256 };
                using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    var buf = new byte[256 * 1024];
                    int n;
                    while ((n = f.Read(buf, 0, buf.Length)) > 0)
                    {
                        if (cancelled != null && cancelled()) return null;
                        foreach (var h in all) h.TransformBlock(buf, 0, n, null, 0);
                        if (copy != null) copy.Write(buf, 0, n);
                    }
                }
                var db = sigs;
                foreach (var h in all) h.TransformFinalBlock(new byte[0], 0, 0);
                if (IsAllowed(Hex(sha256.Hash))) return null;
                foreach (var h in all)
                {
                    string name;
                    if (match == null && db.TryGetValue(Hex(h.Hash), out name)) match = "Known threat: " + name;
                }
            }
            if (match == null && copy != null && Amsi.IsMalware(copy.ToArray(), path)) match = "Flagged by your Windows antivirus engine";
            var result = match == null ? null : new Finding { Path = path, Severity = "High", Reason = match };
            var last = Path.GetExtension(path);
            var before = Path.GetExtension(Path.GetFileNameWithoutExtension(path)).Trim();
            if (result == null && Risky.Contains(last) && Decoy.Contains(before))
                result = new Finding { Path = path, Severity = "Medium", Reason = "Disguised double extension" };
            return result;
        }

        static bool IsLink(string dir)
        {
            return (File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0;
        }

        public static bool IsInside(string path, string folder)
        {
            var p = Path.GetFullPath(path);
            var f = Path.GetFullPath(folder).TrimEnd(Path.DirectorySeparatorChar);
            return p.Equals(f, StringComparison.OrdinalIgnoreCase) || p.StartsWith(f + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }

        // Walks files without following links and without dying on folders we cannot open.
        public static IEnumerable<string> Walk(string root, Func<bool> cancelled)
        {
            if (File.Exists(root)) { yield return root; yield break; }
            var stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0 && !cancelled())
            {
                var dir = stack.Pop();
                string[] files = new string[0], subs = new string[0];
                try { files = Directory.GetFiles(dir); subs = Directory.GetDirectories(dir); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                foreach (var s in subs)
                {
                    try { if (!IsLink(s) && !IsInside(s, DataDir)) stack.Push(s); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
                foreach (var f in files) yield return f;
            }
        }

        // ---------- quarantine ----------
        static void XorCopy(string src, string dst)
        {
            using (var i = File.OpenRead(src))
            using (var o = new FileStream(dst, FileMode.CreateNew))
            {
                var buf = new byte[256 * 1024];
                int n;
                while ((n = i.Read(buf, 0, buf.Length)) > 0)
                {
                    for (int k = 0; k < n; k++) buf[k] ^= 0xA5;
                    o.Write(buf, 0, n);
                }
            }
        }

        public static List<QuarItem> Quarantined()
        {
            lock (quarLock)
            {
                if (!File.Exists(IndexFile)) return new List<QuarItem>();
                // A damaged index throws on purpose, so it is never silently overwritten.
                return new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Deserialize<List<QuarItem>>(File.ReadAllText(IndexFile)) ?? new List<QuarItem>();
            }
        }

        static void SaveIndex(List<QuarItem> items) { WriteAtomic(IndexFile, new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(items)); }

        public static bool IsProtected(string path)
        {
            var win = Environment.GetEnvironmentVariable("WINDIR");
            return !string.IsNullOrEmpty(win) && IsInside(path, win) && !IsInside(path, Path.Combine(win, "Temp"));
        }

        public static void Quarantine(string path, string reason)
        {
            if (IsProtected(path)) throw new UnauthorizedAccessException("Windows system files are protected. Check this one by hand.");
            lock (quarLock)
            {
                var items = Quarantined();
                var dest = Path.Combine(QuarDir, Guid.NewGuid().ToString("N") + ".tsq");
                XorCopy(path, dest);
                items.Add(new QuarItem { original = Path.GetFullPath(path), quarantined = dest, encoded = true, time = DateTime.Now.ToString("yyyy-MM-dd HH:mm"), reason = reason });
                SaveIndex(items);
                try { File.Delete(path); }
                catch (Exception)
                {
                    items.RemoveAt(items.Count - 1);
                    SaveIndex(items);
                    File.Delete(dest);
                    throw;
                }
            }
            Log("Quarantined " + path + " (" + reason + ")");
        }

        static QuarItem Find(List<QuarItem> items, string stored)
        {
            var e = items.FirstOrDefault(i => i.quarantined == stored);
            if (e == null || !IsInside(stored, QuarDir)) throw new InvalidOperationException("Not a quarantined file.");
            return e;
        }

        public static string Restore(string stored)
        {
            lock (quarLock)
            {
                var e = Find(Quarantined(), stored);
                if (File.Exists(e.original)) throw new IOException("A file already exists at " + e.original);
                Directory.CreateDirectory(Path.GetDirectoryName(e.original));
                var plain = File.ReadAllBytes(stored);
                if (e.encoded) for (int k = 0; k < plain.Length; k++) plain[k] ^= 0xA5;
                using (var sha = SHA256.Create()) File.AppendAllText(AllowFile, Hex(sha.ComputeHash(plain)) + "\n");
                using (var o = new FileStream(e.original, FileMode.CreateNew)) o.Write(plain, 0, plain.Length);
                Purge(stored);
                Log("Restored " + e.original);
                return e.original;
            }
        }

        public static void Purge(string stored)
        {
            lock (quarLock)
            {
                var items = Quarantined();
                items.Remove(Find(items, stored));
                File.Delete(stored);
                SaveIndex(items);
            }
        }

        // ---------- false-positive reporting ----------
        public static string ReportFalsePositive(string stored, string context)
        {
            var item = Find(Quarantined(), stored);
            if (!File.Exists(stored)) throw new IOException("The quarantined file is no longer available.");

            var data = File.ReadAllBytes(stored);
            if (item.encoded) for (int k = 0; k < data.Length; k++) data[k] ^= 0xA5;

            string sha256;
            using (var sha = SHA256.Create()) sha256 = Hex(sha.ComputeHash(data));
            var report = new FalsePositiveReport
            {
                sha256 = sha256,
                detection = item.reason,
                fileName = Path.GetFileName(item.original),
                fileSize = data.Length,
                context = context == null ? "" : context.Trim(),
                appVersion = Version,
                osName = Environment.OSVersion.VersionString
            };
            if (report.context.Length > 4000) throw new InvalidDataException("Context must be 4000 characters or fewer.");

            var json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(report);
            var destination = Path.Combine(ReportDir, "false-positive-" + sha256.Substring(0, 12) + "-" +
                DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".json");
            File.WriteAllText(destination, json, new UTF8Encoding(false));
            Log("Created false-positive report " + destination);
            return destination;
        }

        public static void OpenFalsePositiveIssue(string stored, string context)
        {
            var item = Find(Quarantined(), stored);
            if (!File.Exists(stored)) throw new IOException("The quarantined file is no longer available.");

            var data = File.ReadAllBytes(stored);
            if (item.encoded) for (int k = 0; k < data.Length; k++) data[k] ^= 0xA5;
            string sha256;
            using (var sha = SHA256.Create()) sha256 = Hex(sha.ComputeHash(data));

            var title = "[False positive] " + item.reason;
            var body = "## False-positive details\n\nDo not include the file or file contents.\n\n" +
                "- **SHA-256:** `" + sha256 + "`\n" +
                "- **Detection/rule:** " + item.reason + "\n" +
                "- **File name:** " + Path.GetFileName(item.original) + "\n" +
                "- **File size:** " + data.Length + " bytes\n" +
                "- **Theo Security version:** " + Version + "\n" +
                "- **Environment:** " + Environment.OSVersion.VersionString + "\n\n" +
                "## Additional context\n\n" + (string.IsNullOrWhiteSpace(context) ? "No additional context supplied." : context.Trim()) + "\n";
            var query = "?title=" + Uri.EscapeDataString(title) +
                "&body=" + Uri.EscapeDataString(body) +
                "&labels=" + Uri.EscapeDataString("false-positive");
            Process.Start("https://github.com/learnfromfail210/Theo-Security/issues/new" + query);
        }

        // ---------- cleanup and shredder ----------
        public static List<FileInfo> OldTempFiles(string root, TimeSpan minAge)
        {
            var cutoff = DateTime.UtcNow - minAge;
            var found = new List<FileInfo>();
            foreach (var path in Walk(root, () => false))
            {
                try
                {
                    var f = new FileInfo(path);
                    if (f.LastWriteTimeUtc < cutoff && f.CreationTimeUtc < cutoff && (f.Attributes & FileAttributes.ReparsePoint) == 0) found.Add(f);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return found;
        }

        public static void Shred(string path)
        {
            if (IsProtected(path) || IsInside(path, DataDir)) throw new UnauthorizedAccessException("This file is protected.");
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new IOException("Shortcuts and links cannot be shredded.");
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            using (var rng = RandomNumberGenerator.Create())
            {
                var buf = new byte[256 * 1024];
                for (long left = f.Length; left > 0; left -= buf.Length)
                {
                    rng.GetBytes(buf);
                    f.Write(buf, 0, (int)Math.Min(left, buf.Length));
                }
                f.Flush(true);
            }
            File.Delete(path);
            Log("Shredded " + path);
        }
    }
}
