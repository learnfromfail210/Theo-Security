// Real-time protection: watches risky folders and newly started programs.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;

namespace TheoSecurity
{
    public class Shield : IDisposable
    {
        public event Action<Finding, bool> Detected; // finding, was it quarantined
        readonly List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
        readonly Dictionary<string, DateTime> pending = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<int> seen = new HashSet<int>();
        readonly Dictionary<string, int> retries = new Dictionary<string, int>();
        Thread worker;
        ManualResetEvent stop;
        public int Checked;
        public bool Running { get { return worker != null; } }

        public void Start(IEnumerable<string> folders, bool watchProcesses)
        {
            if (Running) return;
            stop = new ManualResetEvent(false);
            foreach (var dir in folders.Where(Directory.Exists))
            {
                try
                {
                    var w = new FileSystemWatcher(dir) { IncludeSubdirectories = true, InternalBufferSize = 65536, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
                    bool tempOnlyRisky = dir.TrimEnd('\\', '/').EndsWith("Temp", StringComparison.OrdinalIgnoreCase);
                    FileSystemEventHandler add = (s, e) => Queue(e.FullPath, tempOnlyRisky);
                    w.Created += add;
                    w.Changed += add;
                    w.Renamed += (s, e) => Queue(e.FullPath, tempOnlyRisky);
                    w.Error += (s, e) => Core.Log("Real-time protection missed some changes in " + dir);
                    w.EnableRaisingEvents = true;
                    watchers.Add(w);
                }
                catch (Exception e) { Core.Log("Cannot watch " + dir + ": " + e.Message); }
            }
            if (watchProcesses) foreach (var p in Process.GetProcesses()) { seen.Add(p.Id); p.Dispose(); }
            worker = new Thread(() => Loop(watchProcesses)) { IsBackground = true, Priority = ThreadPriority.BelowNormal };
            worker.Start();
        }

        void Queue(string path, bool onlyRisky)
        {
            if (onlyRisky && !Core.IsRisky(path)) return;
            if (Core.IsInside(path, Core.DataDir)) return;
            lock (pending) if (pending.Count < 5000) pending[path] = DateTime.UtcNow;
        }

        void Loop(bool watchProcesses)
        {
            var tick = 0;
            while (!stop.WaitOne(500))
            {
                List<string> ready;
                lock (pending)
                {
                    var cutoff = DateTime.UtcNow.AddMilliseconds(-800); // wait for writes to settle
                    ready = pending.Where(p => p.Value < cutoff).Select(p => p.Key).ToList();
                    foreach (var r in ready) pending.Remove(r);
                }
                foreach (var path in ready) Inspect(path, null);
                if (watchProcesses && ++tick % 3 == 0) CheckNewProcesses();
            }
        }

        void CheckNewProcesses()
        {
            var alive = new HashSet<int>();
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    alive.Add(p.Id);
                    if (!seen.Add(p.Id)) continue;
                    string path = null;
                    try { path = p.MainModule.FileName; }
                    catch (Exception) { } // system or elevated process: not readable
                    if (path != null) Inspect(path, p);
                }
            }
            seen.IntersectWith(alive);
        }

        void Inspect(string path, Process running)
        {
            try
            {
                if (!File.Exists(path)) return;
                var f = Core.Check(path, null);
                Interlocked.Increment(ref Checked);
                if (f == null) return;
                bool removed = false;
                if (f.High && !Core.IsProtected(path))
                {
                    if (running != null)
                        try { running.Kill(); running.WaitForExit(3000); }
                        catch (Exception e) { Core.Log("Could not stop " + path + ": " + e.Message); }
                    try { Core.Quarantine(path, f.Reason); removed = true; }
                    catch (Exception e) { Core.Log("Could not quarantine " + path + ": " + e.Message); }
                }
                Core.Log("Real-time: " + f.Severity + " " + path + " - " + f.Reason);
                var handler = Detected;
                if (handler != null) handler(f, removed);
            }
            catch (IOException e) // still locked: retry a few times
            {
                int n;
                retries.TryGetValue(path, out n);
                if (n < 10) { retries[path] = n + 1; lock (pending) pending[path] = DateTime.UtcNow.AddSeconds(2); }
                else { retries.Remove(path); Core.Log("Gave up checking " + path + ": " + e.Message); }
            }
            catch (UnauthorizedAccessException) { }
            catch (Exception e) { Core.Log("Real-time check failed for " + path + ": " + e.Message); }
        }

        public void Dispose()
        {
            if (!Running) return;
            stop.Set();
            foreach (var w in watchers) w.Dispose();
            watchers.Clear();
            worker.Join(2000);
            worker = null;
            lock (pending) pending.Clear();
            seen.Clear();
        }
    }
}
