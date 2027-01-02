// Ravyn Agent - Milestone 6: Windows service and Canary Manager (restore).
// Reads ETW Kernel-File + Kernel-Process and the Sysmon log, attributes every event to a process,
// keeps the seven process_stats counters and groups events into schema v3 messages
// (process_batch, host_batch, process_end, canary_alert, heartbeat).
// M4: canary manifest, early ETW canary alert (point B rule), built-in Watchdog.
// M5: every message is written to a SQLite queue before it is sent; numbers and seq continue after a
//     restart; a sender posts the messages in order and retries; a heartbeat every --heartbeat-seconds.
//     A message the receiver keeps rejecting is set aside (kept, not deleted). Past --queue-max-mb the
//     oldest batches are dropped (alerts and heartbeats are kept). Both are counted in the heartbeat.
// M6: runs as the Windows service "RavynAgent" (--service) or until Ctrl+C (--console), with settings from
//     C:\ProgramData\Ravyn\agent\settings.json; keeps only about one heartbeat period of messages in memory;
//     local copy of messages only when the setting is on; log in C:\ProgramData\Ravyn\agent\agent.log.
//     Canary Manager: keeps a clean copy of each canary (store folder next to the manifest, SYSTEM and
//     Administrators only) and puts a changed, renamed or deleted canary back once nothing has touched it
//     for canary_restore_seconds (60; 20 in test runs; 0 = off). Canaries are still placed by Ravyn-CanarySetup.ps1.
// Run from an administrator PowerShell:
//   Ravyn.Agent.exe --seconds 90 [--url <receiver>] [--queue <db>] [--heartbeat-seconds 60]   (test run, own queue)
//   Ravyn.Agent.exe --console [--settings <file>]      (service logic in this window, until Ctrl+C)
//   Ravyn.Agent.exe --service                          (started by the service manager only)
//   Ravyn.Agent.exe --receiver [--prefix http://127.0.0.1:8787/] [--recv-out C:\Ravyn\recv] [--fail-every N] [--reject-every N] [--token <value>]
//   Ravyn.Agent.exe --export-queue <file.jsonl> [--queue <db>]
//   Ravyn.Agent.exe --burst <empty folder> [--files 1000] [--size-kb 64] [--rate 0]   (M7 load generator, see Burst)
//   self-test (default): creates its own test canaries and manifest under C:\Ravyn\test-canary
//   --no-selftest [--manifest <path>]: watches the real canaries (default manifest below)

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Data.Sqlite;

namespace Ravyn.Agent;

static class Program
{
    static int Main(string[] args)
    {
        if (args.Length >= 3 && args[0] == "--writer")
            return Writer.Run(args[1], args[2]);
        if (args.Length >= 2 && args[0] == "--canary-writer")
            return CanaryTest.Writer(args[1]);
        if (args.Length >= 2 && args[0] == "--burst")
            return Burst.Run(args);

        // Long-running modes read the settings file first; arguments on the command line win over it.
        bool service = args.Contains("--service"), console = args.Contains("--console");
        string settingsFile = Settings.DefaultFile;
        for (int i = 0; i + 1 < args.Length; i++) if (args[i] == "--settings") settingsFile = args[i + 1];
        var s = service || console ? Settings.Load(settingsFile) : new Settings();
        s.Mode = service ? "service" : console ? "console" : "test";
        if (s.Mode != "test") { s.SelfTest = false; s.SessionName = "Ravyn-Agent"; }
        else s.RestoreSeconds = 20;   // test run: the self-test canaries are put back within the 90 s
        string? exportTo = null;
        bool receiver = false;
        string prefix = "http://127.0.0.1:8787/", recvOut = @"C:\Ravyn\recv";
        int failEvery = 0, rejectEvery = 0;
        string? recvToken = null;
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            bool more = i + 1 < args.Length;
            if (a == "--seconds" && more) s.Seconds = int.Parse(args[++i], CultureInfo.InvariantCulture);
            else if (a == "--hold-ms" && more) s.HoldMs = int.Parse(args[++i], CultureInfo.InvariantCulture);
            else if (a == "--flush-ms" && more) s.FlushMs = Math.Max(0, int.Parse(args[++i], CultureInfo.InvariantCulture));
            else if (a == "--no-selftest") s.SelfTest = false;
            else if (a == "--out" && more) s.OutDir = args[++i];
            else if (a == "--manifest" && more) s.Manifest = args[++i];
            else if (a == "--queue" && more) s.QueuePath = args[++i];
            else if (a == "--url" && more) s.Url = args[++i];
            else if (a == "--heartbeat-seconds" && more) s.HeartbeatSeconds = Math.Max(5, int.Parse(args[++i], CultureInfo.InvariantCulture));
            else if (a == "--queue-max-mb" && more) s.QueueMaxMb = Math.Max(1, long.Parse(args[++i], CultureInfo.InvariantCulture));
            else if (a == "--drain-seconds" && more) s.DrainSeconds = Math.Max(0, int.Parse(args[++i], CultureInfo.InvariantCulture));
            else if (a == "--export-queue" && more) exportTo = args[++i];
            else if (a == "--receiver") receiver = true;
            else if (a == "--prefix" && more) prefix = args[++i];
            else if (a == "--recv-out" && more) recvOut = args[++i];
            else if (a == "--fail-every" && more) failEvery = int.Parse(args[++i], CultureInfo.InvariantCulture);
            else if (a == "--reject-every" && more) rejectEvery = int.Parse(args[++i], CultureInfo.InvariantCulture);
            else if (a == "--token" && more) recvToken = args[++i];
            else if (a == "--token-file" && more) s.TokenFile = args[++i];
            else if (a == "--archive-cleanup" && more) s.ArchiveCleanup = args[++i];
            else if (a == "--local-copy") s.LocalCopy = true;
            else if (a == "--restore-seconds" && more) s.RestoreSeconds = Math.Max(0, int.Parse(args[++i], CultureInfo.InvariantCulture));
            else if (a == "--settings" && more) i++;
        }
        if (receiver) return Receiver.Run(prefix, recvOut, failEvery, rejectEvery, recvToken);
        if (exportTo != null) return OutboxQueue.Export(s.QueuePath, exportTo);

        if (s.Seconds < 30) s.Seconds = 30;
        if (service)
        {
            System.ServiceProcess.ServiceBase.Run(new AgentService(s));
            return 0;
        }
        if (TraceEventSession.IsElevated() != true)
        {
            Console.Error.WriteLine("Run this from an administrator PowerShell.");
            return 2;
        }
        if (console)
        {
            var stopConsole = new ManualResetEvent(false);
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; stopConsole.Set(); };
            Console.WriteLine("Ravyn Agent in console mode: Ctrl+C to stop.");
            return new Agent(s).Run(stopConsole);
        }
        return new Agent(s).Run(null);
    }
}

sealed class Settings
{
    public const string AgentDir = @"C:\ProgramData\Ravyn\agent";
    public static readonly string DefaultFile = Path.Combine(AgentDir, "settings.json");
    public string Mode = "test";                      // test (timed run with checks) | console | service
    public int Seconds = 90, HoldMs = 500, HeartbeatSeconds = 60, DrainSeconds = 15;   // hold 500 ms: user decision 2026-12-18 (Pair 2, latency test)
    public int FlushMs = 100;                         // 0 = off; else the ETW session's buffers are flushed every FlushMs (latency test 2026-12-17; default 100 ms since 2026-12-18, user decision)
    public bool SelfTest = true;
    public bool LocalCopy;                            // long-running modes: write every message to hourly JSON-lines files
    public string OutDir = @"C:\Ravyn\out", Manifest = CanaryManifest.DefaultPath;
    public string LocalCopyDir = @"C:\Ravyn\out\local-copy";
    public long LocalCopyMaxMb = 1024;                // item 9: past it the oldest hourly files are removed (user decision 2026-12-18)
    // Test runs use their own queue and ETW session, so they never mix with the installed service.
    public string QueuePath = @"C:\Ravyn\test-queue\queue.db";
    public string SessionName = "Ravyn-Agent-Test";
    public string Url = "http://127.0.0.1:8787/ravyn/v3/messages";
    public long QueueMaxMb = 1024;
    public int RestoreSeconds = 60;                   // Canary Manager: quiet time before a canary is put back; 0 = off
    // Item 7 (Counter Definitions, "Excluded activity"): full program paths whose file operations are sent but not
    // counted (user decision 2026-12-18). The Agent and its built-in Watchdog are excluded by PID, as before.
    public List<string> ExcludedImages = new() { @"C:\Windows\Sysmon64.exe" };
    // 2026-12-18 (user decision, Pair 2's question): under a heavy burst with Defender busy the Agent at normal priority
    // did not get the CPU and stalled for 1-2 min; at AboveNormal the burst delay fell from median 22-48 s to about 1 s.
    public string Priority = "AboveNormal";          // Normal | AboveNormal | BelowNormal | High (RealTime is refused)
    // 2026-12-27 (user decision, Pair 4's proposal): one token per host, sent as "Authorization: Bearer <token>". It is kept in a
    // file of its own (first line), not in settings.json, so the settings can be shown or shared without it. The Agent
    // limits the file to SYSTEM and Administrators at start. No file or an empty one: requests go without the header.
    public string TokenFile = Path.Combine(AgentDir, "token.txt");
    // 2027-01-02 (user decision, limits agreed with Pair 3): Sysmon archive cleanup, done by the Agent because only SYSTEM
    // can open C:\Sysmon. off | dry_run (log what would be removed, remove nothing) | on. dry_run until the log is checked.
    public string ArchiveCleanup = "dry_run";
    public string ArchiveDir = @"C:\Sysmon";
    public int ArchiveMaxDays = 7, ArchiveMaxGb = 5, ArchiveMinFreeGb = 10;

    // settings.json (snake_case names); missing file or fields keep the defaults.
    public static Settings Load(string file)
    {
        var s = new Settings { QueuePath = Path.Combine(AgentDir, "queue.db") };
        if (!File.Exists(file)) return s;
        using var doc = JsonDocument.Parse(File.ReadAllText(file));
        var r = doc.RootElement;
        string? S(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        int? I(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : null;
        bool? B(string k) => r.TryGetProperty(k, out var v) && (v.ValueKind == JsonValueKind.True || v.ValueKind == JsonValueKind.False) ? v.GetBoolean() : null;
        s.Url = S("url") ?? s.Url;
        s.QueuePath = S("queue") ?? s.QueuePath;
        s.Manifest = S("manifest") ?? s.Manifest;
        s.LocalCopyDir = S("local_copy_dir") ?? s.LocalCopyDir;
        s.LocalCopy = B("local_copy") ?? s.LocalCopy;
        s.LocalCopyMaxMb = Math.Max(1, I("local_copy_max_mb") ?? (int)s.LocalCopyMaxMb);
        s.Priority = S("priority") ?? s.Priority;
        s.TokenFile = S("token_file") ?? s.TokenFile;
        s.ArchiveCleanup = S("archive_cleanup") ?? s.ArchiveCleanup;
        s.ArchiveDir = S("archive_dir") ?? s.ArchiveDir;
        s.ArchiveMaxDays = Math.Max(1, I("archive_max_days") ?? s.ArchiveMaxDays);
        s.ArchiveMaxGb = Math.Max(1, I("archive_max_gb") ?? s.ArchiveMaxGb);
        s.ArchiveMinFreeGb = Math.Max(0, I("archive_min_free_gb") ?? s.ArchiveMinFreeGb);
        s.HeartbeatSeconds = Math.Max(5, I("heartbeat_seconds") ?? s.HeartbeatSeconds);
        s.HoldMs = I("hold_ms") ?? s.HoldMs;
        s.FlushMs = Math.Max(0, I("flush_ms") ?? s.FlushMs);
        s.DrainSeconds = Math.Max(0, I("drain_seconds") ?? s.DrainSeconds);
        s.QueueMaxMb = Math.Max(1, I("queue_max_mb") ?? (int)s.QueueMaxMb);
        s.RestoreSeconds = Math.Max(0, I("canary_restore_seconds") ?? s.RestoreSeconds);
        if (r.TryGetProperty("excluded_images", out var ex) && ex.ValueKind == JsonValueKind.Array)
            s.ExcludedImages = ex.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String && x.GetString()!.Length > 0).Select(x => x.GetString()!).ToList();
        return s;
    }
}

// The Windows service: starts the Agent on its own thread and stops it cleanly (final heartbeat, drain).
sealed class AgentService : System.ServiceProcess.ServiceBase
{
    readonly Settings set;
    readonly ManualResetEvent stop = new(false);
    Thread? th;

    public AgentService(Settings s)
    {
        set = s;
        ServiceName = "RavynAgent";
        CanStop = true;
        CanShutdown = true;
        AutoLog = true;
    }

    protected override void OnStart(string[] args)
    {
        th = new Thread(() =>
        {
            try { ExitCode = new Agent(set).Run(stop); }
            catch (Exception ex) { Agent.LogFile($"FATAL {ex}"); ExitCode = 1; Stop(); }
        }) { Name = "agent" };
        th.Start();
    }

    protected override void OnStop() => StopAgent("stop");

    protected override void OnShutdown() => StopAgent("shutdown");

    // 2026-12-17: once the Agent noticed a stop about 4 min after it was asked (Windows already showed the service as
    // stopped). These lines show when the request came and whether the Agent ended in time; "Stopping" shows when it noticed.
    void StopAgent(string why)
    {
        Agent.LogFile($"Service {why} requested");
        RequestAdditionalTime((set.DrainSeconds + 45) * 1000);
        stop.Set();
        bool ended = th?.Join(TimeSpan.FromSeconds(set.DrainSeconds + 40)) ?? true;
        if (!ended) Agent.LogFile($"Service {why}: the Agent is still running after {set.DrainSeconds + 40} s; Windows now shows the service as stopped");
    }
}

// ======================================================================= raw input records
sealed class RawEtw
{
    public DateTime Utc, Recv;
    public bool IsFile;
    public int Id, Pid, Tid;
    public ulong FileObject, FileKey;
    public long IoSize, Offset, IoFlags;
    public string? Name;                       // FileName / FilePath as given (device form)
    public int ProcPid, ParentPid, ExitCode;   // Kernel-Process
    public ulong ProcSeq, ParentSeq;
    public string? Image;
    public Dictionary<string, object?>? Frozen;  // canary event built at arrival (already sent in a canary_alert)
    public Proc? FrozenProc;
}

sealed class RawSys
{
    public DateTime Utc, Recv;
    public int Id;
    public Dictionary<string, string> Data = new(StringComparer.Ordinal);
    public string? D(string k) => Data.TryGetValue(k, out var v) ? v : null;
}

// ======================================================================= process table
sealed class Proc
{
    public int Pid;
    public ulong Seq, ParentSeq;
    public int ParentPid;
    public DateTime? Start, End;
    public int? ExitCode;
    public string? Image, Guid, ParentGuid, ParentImage, CommandLine, User, Integrity;
    public string Source = "none";          // etw_kernel_process | process_list
    public bool LinkedToSysmonEvent1, GuidFromLaterEvent;
    public DateTime? KernelStartRecv, SysmonStartRecv;
}

sealed class ProcessTable
{
    readonly Dictionary<int, List<Proc>> byPid = new();
    readonly Dictionary<int, RawSys> pendingEvent1 = new();
    public readonly string BootStamp;
    public int SeqFromQueryOk, SeqFromQueryFailed;

    public ProcessTable(DateTime bootUtc) { BootStamp = bootUtc.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture); }

    public IEnumerable<Proc> All => byPid.Values.SelectMany(l => l);

    public string? GuidOf(Proc p) => p.Guid ?? (p.Seq != 0 ? $"agent-{BootStamp}-{p.Seq}" : null);

    // Sysmon writes an all-zero ProcessGuid when it cannot tell the process: that is no guid at all.
    public static bool NoGuid(string? g) => string.IsNullOrEmpty(g) || g.Trim('{', '}').All(ch => ch == '0' || ch == '-');
    public string GuidSourceOf(Proc p) => p.Guid != null ? "sysmon" : "agent";

    public void LoadRunning(int agentPid)
    {
        foreach (var sp in System.Diagnostics.Process.GetProcesses())
        {
            using (sp)
            {
                var p = new Proc { Pid = sp.Id, Source = "process_list" };
                p.Image = NativeQuery.ImagePath(sp.Id);
                if (p.Image == null) try { p.Image = sp.ProcessName + ".exe"; } catch { }
                try { p.Start = sp.StartTime.ToUniversalTime(); } catch { }
                ulong seq = NativeQuery.SequenceNumber(sp.Id);
                if (seq != 0) { p.Seq = seq; SeqFromQueryOk++; } else SeqFromQueryFailed++;
                Add(p);
            }
        }
    }

    void Add(Proc p)
    {
        if (!byPid.TryGetValue(p.Pid, out var l)) byPid[p.Pid] = l = new List<Proc>();
        l.Add(p);
    }

    // The process that owned this PID at this time.
    public Proc? Find(int pid, DateTime utc)
    {
        if (!byPid.TryGetValue(pid, out var l)) return null;
        Proc? best = null;
        foreach (var p in l)
        {
            bool started = p.Start == null || p.Start.Value <= utc.AddMilliseconds(50);
            bool alive = p.End == null || utc <= p.End.Value.AddMilliseconds(500);
            if (started && alive && (best == null || (p.Start ?? DateTime.MinValue) > (best.Start ?? DateTime.MinValue)))
                best = p;
        }
        return best;
    }

    // A process seen only through a Sysmon event (no Kernel-Process start, not in the start-up list).
    public Proc AddSysmonOnly(int pid, DateTime utc, string? guid, string? image)
    {
        var p = new Proc { Pid = pid, Start = utc, Guid = guid, Image = image, Source = "none" };
        Add(p);
        return p;
    }

    // The process a Sysmon event belongs to: same ProcessGuid first, then PID and time.
    public Proc? FindForSysmon(int pid, DateTime utc, string guid, string? image)
    {
        if (!byPid.TryGetValue(pid, out var l)) return null;
        var exact = l.LastOrDefault(p => p.Guid == guid);
        if (exact != null) { exact.Image ??= image; return exact; }
        var p2 = Find(pid, utc.AddMilliseconds(200));
        if (p2 == null) return null;
        if (p2.Guid == null) { p2.Guid = guid; p2.GuidFromLaterEvent = true; p2.Image ??= image; return p2; }
        return null;
    }

    // Forgets processes that ended before 'before' (and have no open message stream).
    public int Prune(DateTime before, HashSet<Proc> keep)
    {
        int n = 0;
        foreach (var pid in byPid.Keys.ToList())
        {
            var l = byPid[pid];
            n += l.RemoveAll(p => p.End != null && p.End < before && !keep.Contains(p));
            if (l.Count == 0) byPid.Remove(pid);
        }
        return n;
    }

    public Proc? FindParent(Proc p)
    {
        if (p.ParentPid <= 0 || !byPid.TryGetValue(p.ParentPid, out var l)) return null;
        if (p.ParentSeq != 0) { var bySeq = l.FirstOrDefault(x => x.Seq == p.ParentSeq); if (bySeq != null) return bySeq; }
        return p.Start == null ? null : Find(p.ParentPid, p.Start.Value);
    }

    public Proc OnStart(RawEtw e)
    {
        // A process_list entry for the same PID that is still open must be an earlier owner.
        if (byPid.TryGetValue(e.ProcPid, out var l))
            foreach (var old in l) if (old.End == null) old.End = e.Utc;
        var p = new Proc
        {
            Pid = e.ProcPid, Seq = e.ProcSeq, ParentSeq = e.ParentSeq, ParentPid = e.ParentPid,
            Start = e.Utc, Image = e.Image, Source = "etw_kernel_process", KernelStartRecv = e.Recv
        };
        Add(p);
        if (pendingEvent1.Remove(p.Pid, out var s)) Link(p, s);
        return p;
    }

    public void OnStop(RawEtw e)
    {
        var p = Find(e.ProcPid, e.Utc);
        if (p != null && (p.Seq == 0 || e.ProcSeq == 0 || p.Seq == e.ProcSeq)) { p.End = e.Utc; p.ExitCode = e.ExitCode; }
    }

    // Sysmon Event 1: attach the ProcessGuid and details to the Kernel-Process entry.
    public void OnSysmonEvent1(RawSys s)
    {
        if (!int.TryParse(s.D("ProcessId"), out int pid)) return;
        var p = Find(pid, s.Utc.AddMilliseconds(200));
        if (p != null && p.Source == "etw_kernel_process" && p.Start != null &&
            Math.Abs((p.Start.Value - s.Utc).TotalSeconds) <= 2 && !p.LinkedToSysmonEvent1)
            Link(p, s);
        else
            pendingEvent1[pid] = s;   // Kernel-Process start not processed yet
    }

    static void Link(Proc p, RawSys s)
    {
        if (!NoGuid(s.D("ProcessGuid"))) p.Guid = s.D("ProcessGuid");
        p.Image = s.D("Image") ?? p.Image;
        p.CommandLine = s.D("CommandLine");
        p.User = s.D("User");
        p.Integrity = s.D("IntegrityLevel");
        p.ParentGuid = NoGuid(s.D("ParentProcessGuid")) ? null : s.D("ParentProcessGuid");
        p.ParentImage = s.D("ParentImage");
        p.LinkedToSysmonEvent1 = true;
        p.SysmonStartRecv = s.Recv;
    }

    // Any Sysmon event carries the ProcessGuid: use it when Event 1 was not logged (C5 does not log every
    // process start) or the process was running before the Agent.
    public void LearnGuid(int pid, DateTime utc, string? guid, string? image)
    {
        if (NoGuid(guid)) return;
        var p = Find(pid, utc);
        if (p != null && p.Guid == null) { p.Guid = guid; p.GuidFromLaterEvent = true; p.Image ??= image; }
    }
}

// ======================================================================= formatting
static class Fmt
{
    public static DateTime Ms(DateTime d) => new(d.Ticks - d.Ticks % TimeSpan.TicksPerMillisecond, DateTimeKind.Utc);
    public static string Iso(DateTime utc) => utc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
    public static string? Hex(ulong v) => v == 0 ? null : "0x" + v.ToString("X16", CultureInfo.InvariantCulture);
}

// ======================================================================= one message stream (a process, or the host)
sealed class MsgStream
{
    public static readonly string[] Keys = { "file_write", "bytes_written", "distinct_files_written", "file_read", "bytes_read", "file_rename", "file_delete" };
    public static readonly string[] Levels = { "high", "medium", "low", "unknown" };
    const int DistinctCap = 100_000;
    public const int WindowSeconds = 2;

    public Proc? P;                 // null for the host stream
    public string? Guid;            // fixed at the first message of the stream
    public string GuidSource = "agent";
    public int Seq;                 // last seq sent for this guid, continued from the queue's state after a restart
    public bool SentThisRun;        // the first message of the stream in this run carries the full process block
    public DateTime LastFlush = DateTime.MinValue;
    public DateTime? LastAsOf, EndSeen;
    public bool Closed, CountedSinceAgentStart;
    public readonly List<Dictionary<string, object?>> Pending = new();

    readonly Dictionary<(string, string), long> since = new();
    readonly Dictionary<string, HashSet<string>> filesSince = Levels.ToDictionary(l => l, _ => new HashSet<string>());
    readonly List<(DateTime T, string Key, string Level, long N, string? FileKey)> window = new();
    bool capped;

    public void Add(DateTime t, string key, string level, long n, string? fileKey)
    {
        since[(key, level)] = (since.TryGetValue((key, level), out var v) ? v : 0) + n;
        if (fileKey != null)
        {
            var set = filesSince[level];
            if (set.Count < DistinctCap) set.Add(fileKey);
            else if (!set.Contains(fileKey)) capped = true;
        }
        window.Add((t, key, level, n, fileKey));
    }

    // Window = operations with timestamp in (as_of - 2 s, as_of].
    // Item 10 (Counter Definitions, "0, null and incomplete"): when the Agent started inside the window, every
    // last_window value is null, not 0 (user decision 2026-12-18: the four values null, the shape kept).
    public Dictionary<string, object?> Snapshot(DateTime asOf, bool incomplete, string agentStart, bool windowCovered = true)
    {
        window.RemoveAll(o => o.T <= asOf.AddSeconds(-WindowSeconds));
        var lw = new Dictionary<(string, string), long>();
        var lwFiles = Levels.ToDictionary(l => l, _ => new HashSet<string>());
        foreach (var o in window)
        {
            if (o.T > asOf) continue;
            lw[(o.Key, o.Level)] = (lw.TryGetValue((o.Key, o.Level), out var v) ? v : 0) + o.N;
            if (o.FileKey != null) lwFiles[o.Level].Add(o.FileKey);
        }
        return new Dictionary<string, object?>
        {
            ["as_of"] = Fmt.Iso(asOf),
            ["window_seconds"] = WindowSeconds,
            ["incomplete"] = incomplete,
            ["distinct_files_written_capped"] = capped,
            ["counted_since_agent_start"] = CountedSinceAgentStart,
            ["agent_start"] = agentStart,
            ["since_process_start"] = Block(since, filesSince),
            ["last_window"] = windowCovered ? (object)Block(lw, lwFiles) : NullBlock()
        };
    }

    static Dictionary<string, Dictionary<string, long?>> NullBlock() =>
        Keys.ToDictionary(k => k, k2 => Levels.ToDictionary(l => l, l2 => (long?)null));

    static Dictionary<string, Dictionary<string, long>> Block(Dictionary<(string, string), long> c, Dictionary<string, HashSet<string>> files)
    {
        var b = new Dictionary<string, Dictionary<string, long>>();
        foreach (var k in Keys)
        {
            var row = new Dictionary<string, long>();
            foreach (var l in Levels)
                row[l] = k == "distinct_files_written" ? files[l].Count : (c.TryGetValue((k, l), out var v) ? v : 0);
            b[k] = row;
        }
        return b;
    }

    public long Since(string key, string level) =>
        key == "distinct_files_written" ? filesSince[level].Count : (since.TryGetValue((key, level), out var v) ? v : 0);
}

// ======================================================================= the agent
sealed class Agent
{
    static readonly Guid KernelFile = new("edd08927-9cc4-4e65-b970-c2560fb5c289");
    static readonly Guid KernelProcess = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");
    const ulong FileKeywords = 0x1F90;
    const ulong ProcessKeywords = 0x10;
    const string SysmonLog = "Microsoft-Windows-Sysmon/Operational";
    const string AgentVersion = "0.8.0-m6";
    const int MaxEvents = 2000;
    readonly TimeSpan Hold;                                             // reorder window: events are released this long after arrival
    static readonly TimeSpan SysDeleteHold = TimeSpan.FromSeconds(3);  // Sysmon 23/26 wait for the ETW delete
    static readonly TimeSpan MaxDelay = TimeSpan.FromMilliseconds(500);
    static readonly TimeSpan EndGrace = TimeSpan.FromSeconds(3);       // wait for late events before process_end
    static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";
    static readonly string[] Order = { "event_uid", "timestamp", "received_at", "late", "source", "provider", "raw_event_id", "event_type",
        "rule_name", "pid", "process_guid", "image", "attribution", "attribution_method", "note" };
    static readonly string[] Tail = { "is_canary", "canary_id", "canary_confirmed", "dedup_status", "duplicate_of" };

    readonly int seconds;
    readonly bool selfTest;
    readonly string outDir;
    readonly string host = Environment.MachineName;
    readonly int agentPid = Environment.ProcessId;
    readonly DevicePaths dev = new();
    readonly ProcessTable table;
    readonly DateTime bootUtc;
    DateTime agentStart;
    string bootNote = "";

    // Boot-time finding (2026-12-18, user decision): the boot time is "now minus the time since boot", so it moves
    // when the clock is changed (VMware Tools moved it 409 s on 2026-12-17). It feeds boot_time and the Agent-made
    // process ID agent-<boot>-<seq>, so the first value found in a boot is kept in the queue ("boot:utc") and used
    // again after a restart in the same boot. Same boot = Windows' BootId (registry, grows by 1 at every boot) is the
    // one saved; if BootId cannot be read: the time since boot is not below the one last saved ("boot:tick", saved
    // with every commit) and the new value is less than that time and less than 30 min away from the saved one.
    DateTime KeepBootTime(DateTime computed)
    {
        long tick = Environment.TickCount64;
        long id = BootId();
        long savedUtc = queue.Get("boot:utc"), savedTick = queue.Get("boot:tick"), savedId = queue.Get("boot:id");
        bool same;
        string how;
        if (savedUtc > 0 && id > 0 && savedId > 0) { same = id == savedId; how = $"BootId {id}, saved {savedId}"; }
        else
        {
            double diff = computed.Subtract(DateTimeOffset.FromUnixTimeSeconds(Math.Max(0, savedUtc)).UtcDateTime).TotalMilliseconds;
            same = savedUtc > 0 && tick >= savedTick && Math.Abs(diff) < 30 * 60 * 1000 && diff < savedTick;
            how = id > 0 ? "no BootId saved yet" : "BootId not readable; time since boot";
        }
        if (same)
        {
            var kept = DateTimeOffset.FromUnixTimeSeconds(savedUtc).UtcDateTime;
            long shift = (long)(computed - kept).TotalSeconds;
            if (shift != 0) Count("boot-time-kept-after-clock-change");
            bootNote = $"boot time kept from the queue: {kept:yyyy-MM-dd HH:mm:ss}Z (computed now {computed:HH:mm:ss}Z, {shift:+0;-0;0} s; {how})";
            return kept;
        }
        bootNote = $"boot time saved: {computed:yyyy-MM-dd HH:mm:ss}Z ({(savedUtc > 0 ? "new boot; " : "")}{how})";
        queue.Append(new List<(string Id, string Kind, string Body)>(), new Dictionary<string, long>
        {
            ["boot:utc"] = new DateTimeOffset(computed).ToUnixTimeSeconds(), ["boot:tick"] = tick, ["boot:id"] = id
        });
        return computed;
    }

    // Reads the token (first line of TokenFile) after limiting the file to SYSTEM and Administrators. The token itself is never logged.
    string? LoadToken()
    {
        string f = set.TokenFile;
        if (!File.Exists(f)) { Log($"Token: none ({f} not found); requests are sent without Authorization"); return null; }
        try
        {
            var sec = new System.Security.AccessControl.FileSecurity();
            sec.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { System.Security.Principal.WellKnownSidType.LocalSystemSid, System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid })
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier(sid, null),
                    System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            new FileInfo(f).SetAccessControl(sec);
        }
        catch (Exception ex) { Log($"Token file {f}: rights not set ({ex.Message})"); }
        string? t = null;
        try { t = File.ReadLines(f).FirstOrDefault()?.Trim(); } catch (Exception ex) { Log($"Token file {f} not read: {ex.Message}"); }
        if (string.IsNullOrEmpty(t)) { Log($"Token: {f} is empty; requests are sent without Authorization"); return null; }
        Log($"Token: from {f} ({t.Length} characters), sent as Authorization: Bearer");
        if (set.Url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !set.Url.Contains("127.0.0.1") && !set.Url.Contains("localhost"))
            Log("Warning: the token is sent over http, not https");
        return t;
    }

    void SetPriority()
    {
        try
        {
            if (!Enum.TryParse<ProcessPriorityClass>(set.Priority, true, out var pc) || pc == ProcessPriorityClass.RealTime)
            { Log($"Priority \"{set.Priority}\" not used (allowed: Normal, AboveNormal, BelowNormal, High); AboveNormal used"); pc = ProcessPriorityClass.AboveNormal; }
            using var me = System.Diagnostics.Process.GetCurrentProcess();
            me.PriorityClass = pc;
            Log($"Process priority: {me.PriorityClass}");
        }
        catch (Exception ex) { Log($"Process priority not set: {ex.Message}"); }
    }

    static long BootId()
    {
        try
        {
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters");
            return k?.GetValue("BootId") is int v ? (uint)v : 0;
        }
        catch (Exception) { return 0; }
    }
    volatile int lostNow;
    // Item 5: lost events per source. dropped_events counts since the Agent started (user decision 2026-12-17, as
    // ETW already did); loss_ranges lists the ranges found in the heartbeat's own period.
    // ETW: the session's lost-event count is read every second; a rise gives a range from the previous read to now
    // (one session for Kernel-File and Kernel-Process, so both sources show the same).
    readonly ConcurrentQueue<(DateTime From, DateTime To)> etwLoss = new();
    int etwLostSeen; DateTime etwLostCheckedAt;
    // Sysmon: Windows numbers the records of the Sysmon log one by one (EventRecordID). A jump means records the
    // Agent did not receive (for example the log was overwritten before it was read); the range runs from the time of
    // the record before the jump to the record after it. Not seen: events Sysmon itself did not write, and records
    // written while the Agent was not running.
    readonly ConcurrentQueue<(DateTime From, DateTime To)> sysLoss = new();
    readonly object sysSeqLock = new();
    long sysLastRecord, sysDropped;
    DateTime sysLastRecordTime;

    readonly ConcurrentQueue<RawEtw> etwIn = new();
    readonly ConcurrentQueue<RawSys> sysIn = new();
    readonly List<RawEtw> etwHold = new();
    readonly List<RawSys> sysHold = new();
    // Item 6: system clock changes (System log, Kernel-General Event 1), sent as clock_changed in host batches
    readonly ConcurrentQueue<RawSys> clockIn = new();
    readonly List<RawSys> clockHold = new();
    long systemNumber;
    // ETW times come from the clock as it was when the ETW session started; Sysmon and the Watchdog use the current
    // clock. After a clock change the two differ by the change, until the session restarts (seen 2026-12-17: VMware
    // Tools moved the clock 409 s; Watchdog and Sysmon-delete matching then failed). Every change is added here and
    // to each ETW time, so all sources keep one clock (user decision 2026-12-17). Events in the ~1 s before the
    // change is read keep the old offset.
    long clockOffsetTicks;
    readonly Dictionary<ulong, string> nameByObject = new();
    readonly Dictionary<ulong, string> nameByKey = new();
    // Duplicate write = same FileObject, same FileKey, same offset and size within 5 ms. M7: FileKey was added because
    // Windows reuses a FileObject address for the next file at once; without it a write to another file was taken for a repeat.
    readonly Dictionary<(ulong, ulong, long, long), (DateTime T, string Uid)> lastWrite = new();
    readonly List<(DateTime T, string Path, string Uid)> recentEtwDeletes = new();
    readonly Dictionary<Proc, MsgStream> streams = new();
    readonly HashSet<string> excludedImages = new(StringComparer.OrdinalIgnoreCase);   // item 7: full paths, sent but not counted

    // Item 7: the process's program is in excluded_images (full path, case ignored; device paths are turned into drive paths).
    bool Excluded(Proc p) => excludedImages.Count > 0 && p.Image != null && excludedImages.Contains(dev.ToDos(p.Image));
    readonly Dictionary<string, MsgStream> streamByGuid = new(StringComparer.Ordinal);
    readonly MsgStream hostStream = new() { CountedSinceAgentStart = true, Guid = "host" };
    readonly List<Dictionary<string, object?>> messages = new();
    readonly ConcurrentDictionary<string, long> counts = new();
    long etwNumber, sysNumber;
    readonly List<double> etwLatencyMs = new();
    readonly List<string> afterEnd = new();
    int rundownNames;

    // M4: canaries
    static readonly TimeSpan WatchWait = TimeSpan.FromMilliseconds(2500);  // Watchdog finding waits this long for its ETW event
    string manifestPath;
    string manifestNote = "";
    List<Canary> canaries = new();
    Dictionary<string, Canary> canaryByPath = new(StringComparer.OrdinalIgnoreCase);
    Watchdog? watchdog;
    readonly ConcurrentQueue<WatchRaw> watchIn = new();
    readonly List<WatchRaw> watchPending = new();
    readonly List<(DateTime Recv, DateTime T, Dictionary<string, object?> Ev, Proc? P)> watchHold = new();
    readonly Dictionary<ulong, string> earlyByObject = new();
    readonly Dictionary<ulong, string> earlyByKey = new();
    readonly Dictionary<(ulong, ulong, long, long), (DateTime T, string Uid)> earlyCanaryWrites = new();
    readonly List<(DateTime T, Canary C, Dictionary<string, object?> Ev, Proc? P)> canaryEtw = new();
    readonly List<(DateTime T, Proc P)> recentWriters = new();
    readonly Dictionary<Canary, string> unconfirmedUid = new();   // 2026-12-19: event_uid of the last unconfirmed alert per canary (Watchdog match)
    readonly HashSet<Dictionary<string, object?>> frozen = new();
    readonly List<string> canaryLog = new();
    long wdNumber;
    int alertNumber;
    CanaryTest? canaryTest;
    TimeSpan EndWait => EndGrace + Hold;   // process stops are seen at arrival, before the held events

    // M5: queue, sender, heartbeat
    readonly Settings set;
    readonly OutboxQueue queue;
    Sender? sender;
    int committed;                         // messages[0..committed) are in the queue
    int hbFrom;                            // first message not yet covered by a heartbeat
    DateTime hbPeriodStart, nextHeartbeat;
    long hbNumber;
    int commits;
    readonly HashSet<string> seqDirty = new();
    readonly Dictionary<string, MsgStream> pendingOwner = new();   // event_uid -> stream that holds it, until sent
    readonly HashSet<MsgStream> flushing = new();
    long messagesMade;                     // all messages made in this run (the list keeps only recent ones outside test runs)
    long lastPending;
    long firstQueueId = -1, lastQueueId = -1;

    public Agent(Settings s)
    {
        set = s;
        seconds = s.Seconds; selfTest = s.SelfTest; outDir = s.OutDir;
        manifestPath = s.Manifest;
        Hold = TimeSpan.FromMilliseconds(s.HoldMs);
        queue = new OutboxQueue(s.QueuePath, s.QueueMaxMb * 1024 * 1024);
        // Numbers continue from the last run, so event_uid, alert_id and heartbeat_id stay unique.
        etwNumber = queue.Get("n:etw"); sysNumber = queue.Get("n:sysmon"); wdNumber = queue.Get("n:watchdog"); systemNumber = queue.Get("n:system");
        alertNumber = (int)queue.Get("n:alert"); hbNumber = queue.Get("n:heartbeat");
        hostStream.Seq = (int)queue.Get("seq:host");
        var b = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        bootUtc = new DateTime(b.Year, b.Month, b.Day, b.Hour, b.Minute, b.Second, DateTimeKind.Utc);
        bootUtc = KeepBootTime(bootUtc);
        table = new ProcessTable(bootUtc);
    }

    void Count(string k) => counts.AddOrUpdate(k, 1, (_, v) => v + 1);
    long C(string k) => counts.TryGetValue(k, out var v) ? v : 0;

    bool Timed => set.Mode == "test";

    // Writes to the console in a window, and to agent.log in the long-running modes.
    void Log(string m)
    {
        if (set.Mode != "service") Console.WriteLine(m);
        if (!Timed) LogFile(m);
    }

    static readonly object logLock = new();
    public static void LogFile(string m)
    {
        try
        {
            lock (logLock)
            {
                Directory.CreateDirectory(Settings.AgentDir);
                string f = Path.Combine(Settings.AgentDir, "agent.log");
                if (File.Exists(f) && new FileInfo(f).Length > 10 * 1024 * 1024) File.Move(f, f + ".1", true);
                File.AppendAllText(f, $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}Z {m}{Environment.NewLine}");
            }
        }
        catch { }
    }

    // stop == null: timed test run (--seconds) with the self-test and the summary report.
    // stop != null: runs until stop is set (service or console); no report, memory kept small.
    public int Run(WaitHandle? stop)
    {
        Directory.CreateDirectory(outDir);
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        agentStart = Fmt.Ms(DateTime.UtcNow);
        hbPeriodStart = agentStart;
        nextHeartbeat = agentStart.AddSeconds(set.HeartbeatSeconds);
        Log($"Ravyn Agent {AgentVersion} ({set.Mode}) | PID {agentPid} | {(Timed ? seconds + " s" : "until stopped")} | boot {bootUtc:yyyy-MM-dd HH:mm:ss}Z");
        Log($"Queue: {queue.Path}  (numbers continue from etw {etwNumber}, sysmon {sysNumber}, alert {alertNumber}, heartbeat {hbNumber})  {queue.StatsLine()}");
        Log($"Boot: {bootNote}");
        SetPriority();
        Log($"Sending to: {set.Url}   local copy: {(Timed ? outDir + " (test run)" : set.LocalCopy ? $"{set.LocalCopyDir} (limit {set.LocalCopyMaxMb} MB)" : "off")}");
        if (!Timed && set.LocalCopy) { PrepareLocalCopy(); TrimLocalCopy(); }

        if (selfTest)
        {
            canaryTest = CanaryTest.Prepare();
            manifestPath = canaryTest.ManifestPath;
            Log($"Self-test canaries: {canaryTest.Dir}");
        }
        try { canaries = CanaryManifest.Load(manifestPath); manifestNote = $"{canaries.Count} canaries from {manifestPath}"; }
        catch (Exception ex) { manifestNote = $"manifest not loaded ({manifestPath}): {ex.Message}"; }
        string store = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(manifestPath)) ?? Settings.AgentDir, "store");
        foreach (var c in canaries) { canaryByPath[c.Path] = c; c.Baseline(); }
        if (canaries.Count > 0) CanaryStore.Prepare(store, canaries, Log);
        foreach (var x in set.ExcludedImages) excludedImages.Add(x.Trim());
        Log($"Not counted (sent only): {(excludedImages.Count == 0 ? "none" : string.Join(", ", excludedImages))}");
        Log($"Canaries: {manifestNote}");
        foreach (var c in canaries) Log($"  {c.Id}  {c.Path}  {(c.Gone ? "MISSING" : c.IntactAtStart ? "intact" : "changed since manifest")}  {(c.StoreOk ? "clean copy kept" : "NO clean copy: cannot be put back")}");

        StartEtw();
        // ETW hands real-time events over when a buffer is full or about once a second; flushing more often should cut
        // the late delivery (Pair 2's question, 2026-12-17). Off by default.
        using var flushTimer = set.FlushMs > 0
            ? new Timer(_ => { try { if (Interlocked.Read(ref etwDownSinceTicks) == 0) etw?.Flush(); } catch (Exception) { Count("etw-flush-error"); } }, null, set.FlushMs, set.FlushMs)
            : null;
        if (set.FlushMs > 0) Log($"ETW buffers flushed every {set.FlushMs} ms");

        var rundown = FileRundown.Collect(dev);
        foreach (var kv in rundown)
        {
            nameByKey[kv.Key] = kv.Value; nameByObject.TryAdd(kv.Key, kv.Value);
            earlyByKey[kv.Key] = kv.Value; earlyByObject.TryAdd(kv.Key, kv.Value);
        }
        rundownNames = rundown.Count;
        Log($"File name rundown: {rundownNames} names");

        table.LoadRunning(agentPid);
        Log($"Running processes loaded: {table.All.Count()} (sequence number read for {table.SeqFromQueryOk})");

        using var watcher = new EventLogWatcher(new EventLogQuery(SysmonLog, PathType.LogName, "*"));
        watcher.EventRecordWritten += OnSysmon;
        watcher.Enabled = true;
        using var clockWatcher = new EventLogWatcher(new EventLogQuery("System", PathType.LogName,
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=1]]"));
        clockWatcher.EventRecordWritten += OnClock;
        try { clockWatcher.Enabled = true; } catch (Exception ex) { Log($"Clock change reader not started: {ex.Message}"); }

        var pipeStop = new ManualResetEventSlim(false);
        var pipeThread = new Thread(() => Pipeline(pipeStop)) { IsBackground = true, Name = "pipeline" };
        pipeThread.Start();

        if (canaries.Count > 0)
        {
            watchdog = new Watchdog(canaries, watchIn, set.RestoreSeconds > 0 ? TimeSpan.FromSeconds(set.RestoreSeconds) : null);
            watchdog.Start();
        }
        sender = new Sender(queue.Path, set.Url, LoadToken(), Log);
        sender.Start();
        // Test runs never touch the Sysmon archive.
        var archive = !Timed && set.ArchiveCleanup is "dry_run" or "on" ? new ArchiveCleanup(set, Log) : null;
        if (archive == null) Log($"Sysmon archive cleanup: off{(Timed ? " (test run)" : "")}");
        archive?.Start();

        var sw = Stopwatch.StartNew();
        SelfTest? test = null;
        if (selfTest)
        {
            Thread.Sleep(4000);
            test = SelfTest.Run();
            Log($"Self-test writer PID {test.WriterPid}, marker {test.P1}");
            Thread.Sleep(1000);
            canaryTest!.Run();
            Log($"Canary writer PID {canaryTest.WriterPid}");
        }
        while (Timed ? sw.Elapsed.TotalSeconds < seconds : !stop!.WaitOne(1000))
        {
            if (Timed) Thread.Sleep(1000);
            lostNow = EtwLost();
            CheckEtwLoss(lostNow);
            WatchEtw();
            if (set.Mode == "service") continue;
            long n = Interlocked.Read(ref messagesMade);
            Console.Write($"\r{(int)sw.Elapsed.TotalSeconds,6} s   messages {n,7}   lost {lostNow,5}   queue pending {lastPending,6}   ");
        }
        if (set.Mode != "service") Console.WriteLine();
        Log("Stopping");

        archive?.Stop();
        watchdog?.Stop();
        watcher.Enabled = false;
        try { clockWatcher.Enabled = false; } catch (Exception) { }
        int lost = EtwLost();
        lostNow = lost;
        CheckEtwLoss(lost);
        flushTimer?.Change(Timeout.Infinite, Timeout.Infinite);
        try { etw?.Stop(); } catch (Exception) { }
        etwThread?.Join(5000);
        pipeStop.Set();
        pipeThread.Join(15000);
        try { WriteHeartbeat(lost, DateTime.UtcNow); }   // final heartbeat: covers the rest of the run
        catch (SqliteException ex) { Log($"Final heartbeat not made, queue busy: {ex.Message}"); }
        Commit();
        Log($"Draining the queue (up to {set.DrainSeconds} s)...");
        sender.Stop(TimeSpan.FromSeconds(set.DrainSeconds));
        Log($"Sender: sent {sender.Sent}, send failures {sender.Failures}, set aside {sender.SetAside}, receiver {sender.ReceiverStatus}, queue busy {sender.DbErrors}; queue {queue.StatsLine()}");
        int rc = Timed ? Report(stamp, sw.Elapsed.TotalSeconds, lost, test) : 0;
        try { etw?.Dispose(); } catch (Exception) { }
        queue.Dispose();
        Log($"Stopped after {sw.Elapsed.TotalMinutes:F1} min, {Interlocked.Read(ref messagesMade)} messages");
        return rc;
    }

    // ------------------------------------------------------------------- readers (threads of their own)
    void OnEtw(TraceEvent e)
    {
        bool isFile = e.ProviderGuid == KernelFile;
        bool isProc = e.ProviderGuid == KernelProcess;
        if (!isFile && !isProc) return;
        int id = (int)e.ID;
        Count((isFile ? "etw-file-" : "etw-process-") + id.ToString("D2", CultureInfo.InvariantCulture));
        if (isFile && id is not (10 or 11 or 12 or 15 or 16 or 26 or 27 or 30)) return;   // 11 NameDelete: see ForgetName
        if (isProc && id is not (1 or 2)) return;

        var r = new RawEtw { Utc = e.TimeStamp.ToUniversalTime().AddTicks(Interlocked.Read(ref clockOffsetTicks)), Recv = DateTime.UtcNow, IsFile = isFile, Id = id, Pid = e.ProcessID, Tid = e.ThreadID };
        if (isFile)
        {
            r.FileObject = Payload.U64(e, "FileObject");
            r.FileKey = Payload.U64(e, "FileKey");
            r.IoSize = Payload.I64(e, "IOSize");
            r.Offset = Payload.I64(e, "ByteOffset");
            r.IoFlags = Payload.I64(e, "IOFlags");
            r.Name = Payload.Str(e, "FileName") ?? Payload.Str(e, "FilePath");
        }
        else
        {
            r.ProcPid = (int)Payload.I64(e, "ProcessID");
            r.ProcSeq = Payload.U64(e, "ProcessSequenceNumber");
            r.ParentPid = (int)Payload.I64(e, "ParentProcessID");
            r.ParentSeq = Payload.U64(e, "ParentProcessSequenceNumber");
            r.ExitCode = (int)Payload.I64(e, "ExitCode");
            r.Image = Payload.Str(e, "ImageName");
            if (id == 1 && r.Image == null) { r.Image = NativeQuery.ImagePath(r.ProcPid); Count(r.Image == null ? "process-image-unknown" : "process-image-from-query"); }
        }
        etwIn.Enqueue(r);
    }

    void OnSysmon(object? sender, EventRecordWrittenEventArgs a)
    {
        if (a.EventException != null) { Count("sysmon-read-error"); return; }
        using var rec = a.EventRecord;
        if (rec == null) return;
        TrackSysmonRecord(rec);
        try
        {
            var s = new RawSys { Id = rec.Id, Recv = DateTime.UtcNow };
            var ed = XElement.Parse(rec.ToXml()).Element(Ns + "EventData");
            if (ed != null)
                foreach (var d in ed.Elements(Ns + "Data"))
                    s.Data[(string?)d.Attribute("Name") ?? ""] = d.Value;
            s.Utc = SysTime(s.D("UtcTime")) ?? rec.TimeCreated?.ToUniversalTime() ?? s.Recv;
            if (s.Utc > s.Recv) s.Utc = s.Recv;
            Count("sysmon-" + rec.Id.ToString("D3", CultureInfo.InvariantCulture));
            sysIn.Enqueue(s);
        }
        catch (Exception) { Count("sysmon-parse-error"); }
    }

    // ------------------------------------------------------------------- ETW session: start, watch, start again
    // 2026-12-19 (user decision): when the ETW session stops (for example stopped from outside), the reader thread
    // ends. The Agent notices it within a second, says so in agent.log, and tries to start the session again every
    // 10 s. While it is down: heartbeat status "stopped" ("degraded" when it was down during the period and is back),
    // the time without ETW in loss_ranges (dropped_events cannot grow: the number of lost events is unknown),
    // last_window null for windows that overlap the outage, and incomplete = true from then on. A new session
    // takes the current clock, so the clock correction starts again at 0, and the file name tables are refilled from
    // a new rundown (names freed while the session was down were not seen).
    TraceEventSession? etw;
    Thread? etwThread;
    readonly object etwState = new();
    int etwLostBase, etwLastSessionLost, etwStops;
    long etwDownSinceTicks;                        // 0 = running; else start of the part not yet in loss_ranges
    long etwOutStartTicks, etwOutEndTicks;         // last outage (end = MaxValue while it lasts)
    long etwBackAtTicks;
    volatile bool etwEverDown;
    double etwDownSeconds;
    DateTime nextEtwTry;
    string? etwLastError;
    Dictionary<ulong, string>? nameReset;          // new rundown, applied by the pipeline thread

    void StartEtw()
    {
        var s = new TraceEventSession(set.SessionName) { BufferSizeMB = 64, StopOnDispose = true };
        try
        {
            s.EnableProvider(KernelFile, TraceEventLevel.Verbose, FileKeywords);
            s.EnableProvider(KernelProcess, TraceEventLevel.Verbose, ProcessKeywords);
            var parser = new RegisteredTraceEventParser(s.Source);
            parser.All += OnEtw;
        }
        catch { s.Dispose(); throw; }
        var th = new Thread(() => { try { s.Source.Process(); } catch (Exception) { Count("etw-reader-error"); } }) { IsBackground = true, Name = "etw-reader" };
        etw = s; etwThread = th;
        th.Start();
    }

    // Events lost since the Agent started, over all sessions it ran.
    int EtwLost()
    {
        if (Interlocked.Read(ref etwDownSinceTicks) == 0 && etw != null)
            try { etwLastSessionLost = etw.EventsLost; } catch (Exception) { }
        return etwLostBase + etwLastSessionLost;
    }

    void WatchEtw()
    {
        DateTime now = DateTime.UtcNow;
        if (Interlocked.Read(ref etwDownSinceTicks) == 0)
        {
            if (etwThread == null || etwThread.IsAlive) return;
            lock (etwState)
            {
                Interlocked.Exchange(ref etwDownSinceTicks, now.Ticks);
                Interlocked.Exchange(ref etwOutStartTicks, now.Ticks);
                Interlocked.Exchange(ref etwOutEndTicks, long.MaxValue);
                etwEverDown = true;
                etwStops++;
            }
            etwLostBase += etwLastSessionLost; etwLastSessionLost = 0;
            etwLastError = null;
            Log($"ETW session \"{set.SessionName}\" stopped (stop {etwStops}); starting it again, every 10 s until it works");
            nextEtwTry = now;
        }
        if (now < nextEtwTry) return;
        nextEtwTry = now.AddSeconds(10);
        try
        {
            try { etw?.Dispose(); } catch (Exception) { }
            etw = null;
            Interlocked.Exchange(ref clockOffsetTicks, 0);   // the new session takes the current clock
            StartEtw();
        }
        catch (Exception ex)
        {
            if (ex.Message != etwLastError) Log($"ETW session not started again yet: {ex.Message}");
            etwLastError = ex.Message;
            return;
        }
        var names = FileRundown.Collect(dev);
        Interlocked.Exchange(ref nameReset, names);
        DateTime back = DateTime.UtcNow, outStart;
        lock (etwState)
        {
            etwLoss.Enqueue((Fmt.Ms(new DateTime(Interlocked.Read(ref etwDownSinceTicks), DateTimeKind.Utc)), Fmt.Ms(back)));
            outStart = new DateTime(Interlocked.Read(ref etwOutStartTicks), DateTimeKind.Utc);
            Interlocked.Exchange(ref etwOutEndTicks, back.Ticks);
            Interlocked.Exchange(ref etwBackAtTicks, back.Ticks);
            Interlocked.Exchange(ref etwDownSinceTicks, 0);
            etwDownSeconds += (back - outStart).TotalSeconds;
        }
        Log($"ETW session started again after {(back - outStart).TotalSeconds:F0} s; file name rundown: {names.Count} names");
    }

    // The counter window (as_of - window, as_of] does not overlap the last ETW outage.
    bool EtwWindowCovered(DateTime asOf)
    {
        long s = Interlocked.Read(ref etwOutStartTicks), e = Interlocked.Read(ref etwOutEndTicks);
        if (s == 0) return true;
        return e <= asOf.AddSeconds(-MsgStream.WindowSeconds).Ticks || s > asOf.Ticks;
    }

    // Heartbeat: an outage still going on goes into this period's loss_ranges up to now, and goes on from now.
    string EtwStatusForHeartbeat(DateTime now, DateTime periodStart)
    {
        lock (etwState)
        {
            long ds = Interlocked.Read(ref etwDownSinceTicks);
            if (ds != 0)
            {
                etwLoss.Enqueue((Fmt.Ms(new DateTime(ds, DateTimeKind.Utc)), Fmt.Ms(now)));
                Interlocked.Exchange(ref etwDownSinceTicks, now.Ticks);
                return "stopped";
            }
            return Interlocked.Read(ref etwBackAtTicks) > periodStart.Ticks ? "degraded" : "running";
        }
    }

    void CheckEtwLoss(int lost)
    {
        DateTime now = DateTime.UtcNow;
        if (etwLostCheckedAt == default) etwLostCheckedAt = agentStart;
        if (lost > etwLostSeen) { etwLoss.Enqueue((Fmt.Ms(etwLostCheckedAt), Fmt.Ms(now))); etwLostSeen = lost; }
        etwLostCheckedAt = now;
    }

    void TrackSysmonRecord(EventRecord rec)
    {
        if (rec.RecordId is not long id) return;
        DateTime t = rec.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;
        lock (sysSeqLock)
        {
            if (sysLastRecord > 0 && id > sysLastRecord + 1)
            {
                Interlocked.Add(ref sysDropped, id - sysLastRecord - 1);
                sysLoss.Enqueue((Fmt.Ms(sysLastRecordTime), Fmt.Ms(t < sysLastRecordTime ? sysLastRecordTime : t)));
            }
            if (id < sysLastRecord) Count("sysmon-record-number-restarted");   // log cleared: not a loss
            sysLastRecord = id; sysLastRecordTime = t;
        }
    }

    static List<object> Ranges(ConcurrentQueue<(DateTime From, DateTime To)> q)
    {
        var list = new List<object>();
        while (q.TryDequeue(out var r)) list.Add(new Dictionary<string, object?> { ["from"] = Fmt.Iso(r.From), ["to"] = Fmt.Iso(r.To) });
        return list;
    }

    // Kernel-General Event 1: NewTime, OldTime (UTC, ISO), ProcessName (device path) of the process that set the clock.
    void OnClock(object? sender, EventRecordWrittenEventArgs a)
    {
        if (a.EventException != null) { Count("clock-read-error"); return; }
        using var rec = a.EventRecord;
        if (rec == null) return;
        try
        {
            var s = new RawSys { Id = rec.Id, Recv = DateTime.UtcNow };
            var ed = XElement.Parse(rec.ToXml()).Element(Ns + "EventData");
            if (ed != null)
                foreach (var d in ed.Elements(Ns + "Data"))
                    s.Data[(string?)d.Attribute("Name") ?? ""] = d.Value;
            s.Utc = rec.TimeCreated?.ToUniversalTime() ?? s.Recv;
            if (s.Utc > s.Recv) s.Utc = s.Recv;
            Count("clock-changed");
            if (IsoTime(s.D("OldTime")) is DateTime o && IsoTime(s.D("NewTime")) is DateTime n)
            {
                long total = Interlocked.Add(ref clockOffsetTicks, (n - o).Ticks);
                Log($"Clock changed by {(n - o).TotalMilliseconds:F0} ms ({s.D("ProcessName")}); ETW times now corrected by {total / TimeSpan.TicksPerMillisecond} ms");
            }
            clockIn.Enqueue(s);
        }
        catch (Exception) { Count("clock-parse-error"); }
    }

    static DateTime? IsoTime(string? t) =>
        t != null && DateTime.TryParse(t, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d)
            ? DateTime.SpecifyKind(d, DateTimeKind.Utc) : null;

    void HandleClock(RawSys s, DateTime cut)
    {
        var oldT = IsoTime(s.D("OldTime"));
        var newT = IsoTime(s.D("NewTime"));
        if (oldT == null || newT == null) { Count("clock-skipped-no-times"); return; }
        var ev = Base("system", ++systemNumber, s.Utc, s.Recv, "Microsoft-Windows-Kernel-General", 1);
        ev["event_type"] = "clock_changed";
        ev["pid"] = null;
        ev["process_guid"] = null;
        ev["attribution"] = "unknown";
        ev["attribution_method"] = "none";
        ev["old_time"] = Fmt.Iso(Fmt.Ms(oldT.Value));
        ev["new_time"] = Fmt.Iso(Fmt.Ms(newT.Value));
        ev["delta_ms"] = (long)Math.Round((newT.Value - oldT.Value).TotalMilliseconds);
        ev["changed_by"] = s.D("ProcessName") is string pn && pn.Length > 0 ? dev.ToDos(pn) : null;
        Route(ev, null, Fmt.Ms(s.Utc), cut);
    }

    static DateTime? SysTime(string? t) =>
        t != null && DateTime.TryParseExact(t, "yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d) ? d : null;

    // ------------------------------------------------------------------- pipeline (one thread)
    void Pipeline(ManualResetEventSlim stop)
    {
        while (true)
        {
            bool final = stop.IsSet;
            if (Interlocked.Exchange(ref nameReset, null) is { } nr)
            {
                // ETW session started again: names freed while it was down were not seen, so the tables start again
                foreach (var map in new[] { nameByObject, nameByKey, earlyByObject, earlyByKey }) map.Clear();
                foreach (var kv in nr)
                {
                    nameByKey[kv.Key] = kv.Value; nameByObject.TryAdd(kv.Key, kv.Value);
                    earlyByKey[kv.Key] = kv.Value; earlyByObject.TryAdd(kv.Key, kv.Value);
                }
                Count("name-tables-reset-etw-restart");
            }
            while (sysIn.TryDequeue(out var s))
            {
                // Process identity is learned at once, before the held ETW events are attributed.
                if (s.Id == 1) table.OnSysmonEvent1(s);
                else table.LearnGuid(PidOf(s), s.Utc, s.D("ProcessGuid"), s.D("Image"));
                sysHold.Add(s);
            }
            // ETW at arrival: process starts and stops, file names, and the early canary check.
            while (etwIn.TryDequeue(out var e)) { Arrive(e); etwHold.Add(e); }
            while (watchIn.TryDequeue(out var w)) watchPending.Add(w);
            if (watchdog != null) while (watchdog.Notes.TryDequeue(out var note)) { Log(note); canaryLog.Add($"{Fmt.Iso(DateTime.UtcNow)} {note}"); }
            DateTime now = DateTime.UtcNow;
            EmitWatchdog(now, final);
            DateTime cut = Fmt.Ms(final ? now : now - Hold);   // snapshot time: every event received by then is in

            var ready = etwHold.Where(e => e.Recv <= cut).OrderBy(e => e.Utc).ToList();
            if (ready.Count > 0)
            {
                var set = new HashSet<RawEtw>(ready);
                etwHold.RemoveAll(set.Contains);
                foreach (var e in ready) HandleEtw(e, cut);
            }
            var sReady = sysHold.Where(s => s.Recv <= cut && (!(s.Id is 23 or 26) || final || now - s.Recv >= SysDeleteHold)).OrderBy(s => s.Utc).ToList();
            if (sReady.Count > 0)
            {
                var set = new HashSet<RawSys>(sReady);
                sysHold.RemoveAll(set.Contains);
                foreach (var s in sReady) HandleSys(s, cut);
            }
            while (clockIn.TryDequeue(out var clk)) clockHold.Add(clk);
            foreach (var ck in clockHold.Where(x => x.Recv <= cut).OrderBy(x => x.Utc).ToList()) { clockHold.Remove(ck); HandleClock(ck, cut); }
            var wReady = watchHold.Where(x => x.Recv <= cut).ToList();
            foreach (var x in wReady) { watchHold.Remove(x); Route(x.Ev, x.P, x.T, cut); }

            bool drained = etwHold.Count == 0 && sysHold.Count == 0 && clockHold.Count == 0 && watchPending.Count == 0 && watchHold.Count == 0;
            Batcher(now, cut, final && drained);
            if (!final && now >= nextHeartbeat)
            {
                // M7: a busy database must not stop the Agent; the heartbeat is then made next round.
                bool hbOk = true;
                try { WriteHeartbeat(lostNow, now); } catch (SqliteException) { hbOk = false; Count("heartbeat-busy"); }
                if (hbOk) { nextHeartbeat = now.AddSeconds(set.HeartbeatSeconds); Housekeep(now); }
            }
            Commit();   // this round's messages and the numbers, in one transaction, before they can be sent
            recentEtwDeletes.RemoveAll(d => now - d.T > TimeSpan.FromSeconds(30));
            canaryEtw.RemoveAll(c => now - c.T > TimeSpan.FromSeconds(60));
            recentWriters.RemoveAll(r => now - r.T > TimeSpan.FromSeconds(30));
            if (earlyCanaryWrites.Count > 10_000) earlyCanaryWrites.Clear();
            if (final && drained && etwIn.IsEmpty && sysIn.IsEmpty && clockIn.IsEmpty && watchIn.IsEmpty) break;
            Thread.Sleep(100);
        }
    }

    static int PidOf(RawSys s) => int.TryParse(s.Id == 10 ? s.D("SourceProcessId") : s.D("ProcessId"), out var p) ? p : -1;

    // ------------------------------------------------------------------- ETW events
    void HandleEtw(RawEtw e, DateTime cut)
    {
        if (!e.IsFile) return;   // process start and stop were applied at arrival (time-based, so order does not matter)
        if (e.Id is 10 or 11 or 12 or 30)
        {
            if (e.Id == 11 || e.Name == null) { ForgetName(e, nameByObject, nameByKey); return; }
            if (e.FileObject != 0) nameByObject[e.FileObject] = e.Name; if (e.FileKey != 0) nameByKey[e.FileKey] = e.Name;
            return;
        }
        if (e.Pid == agentPid) { Count("excluded-agent-own-io"); return; }

        DateTime t = Fmt.Ms(e.Utc);
        etwLatencyMs.Add((e.Recv - e.Utc).TotalMilliseconds);
        string? known = Lookup(e.FileObject, e.FileKey);

        if (e.Frozen != null)
        {
            // Canary event already built and sent at arrival: same content goes into the batch.
            var fe = e.Frozen;
            if (e.Id == 16 && (string)fe["dedup_status"]! == "unique" && e.FileObject != 0)
                lastWrite[(e.FileObject, e.FileKey, e.Offset, e.IoSize)] = (e.Utc, (string)fe["event_uid"]!);
            if (e.Id == 26 && fe["file_path"] is string fp) recentEtwDeletes.Add((e.Utc, fp, (string)fe["event_uid"]!));
            if (e.Id == 27 && e.Name != null) { if (e.FileObject != 0) nameByObject[e.FileObject] = e.Name; if (e.FileKey != 0) nameByKey[e.FileKey] = e.Name; }
            Count("attr-" + (string)fe["attribution"]!);
            if (!Route(fe, e.FrozenProc, t, cut)) Count("canary-event-dropped-after-process-end");
            return;
        }

        var (proc, level, method, note) = Classify(e.Pid, e.Utc);

        if (e.Id == 15)   // reads: counters only
        {
            Count(known == null ? "read-no-name" : "read-named");
            var rs = proc == null ? hostStream : StreamOf(proc);
            if (proc != null && Excluded(proc)) { Count("not-counted-excluded-image"); return; }
            if (!rs.Closed) { rs.Add(t, "file_read", level, 1, null); rs.Add(t, "bytes_read", level, e.IoSize, null); }
            return;
        }

        Count("attr-" + level);
        if (e.Id == 16)
        {
            Count(known == null ? "write-no-name" : "write-named");
            if ((e.IoFlags & 0x2) != 0) Count(e.Pid == 4 ? "write-paging-system" : "write-paging-in-process");
        }
        var ev = BuildEtw(e, known, level, method, note, lastWrite);
        if (e.Id == 26 && ev["file_path"] is string dp) recentEtwDeletes.Add((e.Utc, dp, (string)ev["event_uid"]!));
        if (e.Id == 27 && e.Name != null) { if (e.FileObject != 0) nameByObject[e.FileObject] = e.Name; if (e.FileKey != 0) nameByKey[e.FileKey] = e.Name; }
        var c = Mark(ev);
        if (!Route(ev, proc, t, cut)) return;
        if (c != null)
        {
            // The early check missed it (file name not known at arrival): alert now, still ahead of the batch.
            Count("canary-detected-late");
            if (IsArchive(ev)) { Count("canary-archive-no-alert"); return; }
            canaryEtw.Add((e.Utc, c, ev, proc));
            if (PointB(ev, c)) Count("canary-pointb-suppressed");
            else { SendAlert("unconfirmed", c, ev, proc, e.Utc.AddSeconds(-1), e.Utc); Count("canary-alert-late-detected"); }
        }
    }

    // Builds the schema v3 ETW event (write, delete or rename).
    Dictionary<string, object?> BuildEtw(RawEtw e, string? known, string level, string method, string? note,
        Dictionary<(ulong, ulong, long, long), (DateTime T, string Uid)> writes)
    {
        var ev = Base("etw", ++etwNumber, e.Utc, e.Recv, "Microsoft-Windows-Kernel-File", e.Id);
        ev["pid"] = e.Pid;
        ev["process_guid"] = null;
        ev["attribution"] = level;
        ev["attribution_method"] = method;
        if (note != null) ev["note"] = note;
        if (e.Id == 16)
        {
            ev["event_type"] = "file_write";
            ev["file_path"] = known == null ? null : dev.ToDos(known);
            ev["file_key"] = Fmt.Hex(e.FileKey);
            ev["bytes"] = e.IoSize;
            ev["offset"] = e.Offset;
            var key = (e.FileObject, e.FileKey, e.Offset, e.IoSize);
            if (e.FileObject != 0 && writes.TryGetValue(key, out var prev) && (e.Utc - prev.T).TotalMilliseconds <= 5)
            { ev["dedup_status"] = "duplicate"; ev["duplicate_of"] = prev.Uid; }
            else writes[key] = (e.Utc, (string)ev["event_uid"]!);
            if (writes.Count > 200_000) writes.Clear();
        }
        else if (e.Id == 26)
        {
            string? p = e.Name ?? known;
            ev["event_type"] = "file_delete";
            ev["file_path"] = p == null ? null : dev.ToDos(p);
            ev["file_key"] = Fmt.Hex(e.FileKey);
        }
        else
        {
            string? newDos = e.Name == null ? null : dev.ToDos(e.Name);
            ev["event_type"] = "file_rename";
            ev["file_path"] = known == null ? null : dev.ToDos(known);
            ev["new_file_path"] = newDos;
            ev["old_path_status"] = known == null ? "unresolved" : "resolved";
            ev["file_key"] = Fmt.Hex(e.FileKey);
            if (newDos != null && newDos.StartsWith(@"C:\Sysmon\", StringComparison.OrdinalIgnoreCase)) ev["note"] = "sysmon_archive";
        }
        return ev;
    }

    // ------------------------------------------------------------------- at arrival (before the hold)
    void Arrive(RawEtw e)
    {
        if (!e.IsFile)
        {
            if (e.Id == 1) table.OnStart(e); else table.OnStop(e);
            return;
        }
        if (e.Id is 10 or 11 or 12 or 30)
        {
            if (e.Id == 11 || e.Name == null) ForgetName(e, earlyByObject, earlyByKey); else EarlyName(e);
            return;
        }
        if (e.Id is not (16 or 26 or 27)) return;

        // old name first: a rename then stores its new name
        // FileKey first, FileObject second (2026-12-19, see Lookup)
        string? known = (e.FileKey != 0 && earlyByKey.TryGetValue(e.FileKey, out var b)) ? b
                      : (e.FileObject != 0 && earlyByObject.TryGetValue(e.FileObject, out var a)) ? a : null;
        if (e.Id == 27 && e.Name != null) EarlyName(e);
        if (e.Pid == agentPid) return;
        if (canaries.Count == 0) { if (e.Id == 16) RememberWriter(e); return; }

        string? path = e.Id == 26 ? (e.Name ?? known) : known;
        string? dos = path == null ? null : dev.ToDos(path);
        string? newDos = e.Id == 27 && e.Name != null ? dev.ToDos(e.Name) : null;
        Canary? c = null;
        if (dos != null) canaryByPath.TryGetValue(dos, out c);
        if (c == null && newDos != null) canaryByPath.TryGetValue(newDos, out c);
        if (e.Id == 16) RememberWriter(e);
        if (c == null) return;

        var (proc, level, method, note) = Classify(e.Pid, e.Utc);
        var ev = BuildEtw(e, known, level, method, note, earlyCanaryWrites);
        Mark(ev);
        var st = proc == null ? hostStream : StreamOf(proc);
        if (st.Closed) { Count("canary-event-after-process-end"); return; }
        if (proc != null) ev["process_guid"] = st.Guid;
        if (st.LastAsOf != null && Fmt.Ms(e.Utc) <= st.LastAsOf.Value) ev["late"] = true;
        frozen.Add(ev);
        e.Frozen = ev; e.FrozenProc = proc;
        Count("canary-detected-early");
        // Sysmon copying a canary into its archive (a PID 4 rename into C:\Sysmon\) is not an attack:
        // it stays in the batch, marked as canary, but raises no alert and is not a Watchdog match.
        if (IsArchive(ev)) { Count("canary-archive-no-alert"); return; }
        canaryEtw.Add((e.Utc, c, ev, proc));
        if (PointB(ev, c)) { Count("canary-pointb-suppressed"); return; }
        if ((string)ev["dedup_status"]! != "unique") { Count("canary-duplicate-no-alert"); return; }
        SendAlert("unconfirmed", c, ev, proc, e.Utc.AddSeconds(-1), e.Utc);
    }

    static bool IsArchive(Dictionary<string, object?> ev) => ev.TryGetValue("note", out var n) && (string?)n == "sysmon_archive";

    // File names (2026-12-18, user decision): Windows gives a freed FileKey and FileObject address to the next file
    // at once. The name tables kept the old name, so writes of another file were sent with a wrong file_path (in the
    // M7 run of 2026-12-18 15:44 UTC over 13,000 writes of the test receiver and System were named as canaries; point B
    // happened to stop alerts). Now: Kernel-File 11 (NameDelete) forgets the name of its FileKey, and a create (12, 30)
    // with no name forgets the name of its FileObject. A write whose name is then unknown is sent with file_path null.
    void ForgetName(RawEtw e, Dictionary<ulong, string> byObject, Dictionary<ulong, string> byKey)
    {
        if (e.Id == 11) { if (e.FileKey != 0 && byKey.Remove(e.FileKey) && byKey == nameByKey) Count("name-forgotten-namedelete"); }
        else if (e.FileObject != 0 && byObject.Remove(e.FileObject) && byObject == nameByObject) Count("name-forgotten-create-without-name");
    }

    void EarlyName(RawEtw e)
    {
        if (e.FileObject != 0) earlyByObject[e.FileObject] = e.Name!;
        if (e.FileKey != 0) earlyByKey[e.FileKey] = e.Name!;
    }

    void RememberWriter(RawEtw e)
    {
        var p = e.Pid == 4 ? null : table.Find(e.Pid, e.Utc);
        if (p != null && (recentWriters.Count == 0 || recentWriters[^1].P != p || (e.Utc - recentWriters[^1].T).TotalMilliseconds > 100))
            recentWriters.Add((e.Utc, p));
    }

    // Canary marking from the manifest: exact path (or the new path of a rename).
    Canary? Mark(Dictionary<string, object?> ev)
    {
        if (canaries.Count == 0) return null;
        Canary? c = null;
        if (ev.TryGetValue("file_path", out var fp) && fp is string p) canaryByPath.TryGetValue(p, out c);
        if (c == null && ev.TryGetValue("new_file_path", out var np) && np is string n) canaryByPath.TryGetValue(n, out c);
        if (c == null) return null;
        ev["is_canary"] = true;
        ev["canary_id"] = c.Id;
        ev["canary_confirmed"] = (string)ev["source"]! == "watchdog";
        return c;
    }

    // Point B: a write that is a whole number of 4 KB pages and larger than the canary is a cache flush,
    // not an early signal. It stays in the batch; the Watchdog still checks the file.
    static bool PointB(Dictionary<string, object?> ev, Canary c) =>
        (string)ev["event_type"]! == "file_write" && ev["bytes"] is long n && n > 0 && n % 4096 == 0 && n > c.ManifestSize;

    void SendAlert(string confirmation, Canary c, Dictionary<string, object?> ev, Proc? proc, DateTime from, DateTime to)
    {
        var m = Envelope("canary_alert");
        m["alert_id"] = $"{host}:canary:{++alertNumber}";
        m["reason"] = "critical";
        m["confirmation"] = confirmation;
        m["canary_id"] = c.Id;
        m["canary_path"] = c.Path;
        m["process"] = proc == null ? null : ProcessObject(StreamOf(proc), false, false);
        m["attribution"] = ev["attribution"];
        m["candidates"] = proc == null ? Candidates(from, to) : new List<object>();
        m["events"] = new List<Dictionary<string, object?>> { Strip(ev) };
        lock (messages) messages.Add(m);
        Interlocked.Increment(ref messagesMade);
        Count("canary-alert-" + confirmation);
        if (confirmation == "unconfirmed") unconfirmedUid[c] = (string)ev["event_uid"]!;
        canaryLog.Add($"{m["sent_at"]} alert {m["alert_id"]} {confirmation} {ev["event_type"]} {c.Path} pid {ev["pid"]} {ev["attribution"]}");
    }

    List<object> Candidates(DateTime from, DateTime to)
    {
        var list = new List<object>();
        foreach (var p in recentWriters.Where(r => r.T >= from && r.T <= to.AddMilliseconds(200)).Select(r => r.P).Distinct())
        {
            string? g = streams.TryGetValue(p, out var st) ? st.Guid : table.GuidOf(p);
            list.Add(new Dictionary<string, object?> { ["guid"] = g, ["pid"] = p.Pid, ["image"] = p.Image == null ? null : dev.ToDos(p.Image) });
        }
        return list;
    }

    // ------------------------------------------------------------------- Watchdog findings
    // A finding waits for its ETW event (at most WatchWait). The Watchdog event takes the process and
    // attribution level of that ETW event and points to it with duplicate_of (corroborating).
    void EmitWatchdog(DateTime now, bool final)
    {
        foreach (var w in watchPending.ToList())
        {
            var match = MatchEtw(w);
            bool known = match != null && (string)match.Value.Ev["attribution"]! != "unknown";
            if (!known && !final && now - w.Detected < WatchWait) continue;
            watchPending.Remove(w);

            var ev = Base("watchdog", ++wdNumber, w.Detected, DateTime.UtcNow, null, null);
            ev["event_type"] = w.Type;
            ev["pid"] = match?.Ev["pid"];
            ev["process_guid"] = match?.Ev["process_guid"];
            ev["attribution"] = match == null ? "unknown" : match.Value.Ev["attribution"];
            ev["attribution_method"] = match == null ? "none" : "watchdog_etw_match";
            ev["file_path"] = w.C.Path;
            if (w.Type == "canary_renamed") ev["new_file_path"] = w.NewPath;
            ev["last_intact_utc"] = Fmt.Iso(w.LastIntact);
            ev["detected_utc"] = Fmt.Iso(w.Detected);
            ev["before"] = new Dictionary<string, object?> { ["size"] = w.BeforeSize, ["sha256"] = w.BeforeSha };
            // Field Reference: after is null for a delete only. A renamed canary's after is the file at its new path.
            ev["after"] = w.Type == "canary_modified" || (w.Type == "canary_renamed" && w.AfterSha != null)
                ? new Dictionary<string, object?> { ["size"] = w.AfterSize, ["sha256"] = w.AfterSha } : null;
            Mark(ev);
            ev["is_canary"] = true; ev["canary_id"] = w.C.Id; ev["canary_confirmed"] = true;
            if (match != null) { ev["dedup_status"] = "corroborating"; ev["duplicate_of"] = match.Value.Ev["event_uid"]; }

            var proc = match?.P;
            var st = proc == null ? hostStream : StreamOf(proc);
            if (st.LastAsOf != null && Fmt.Ms(w.Detected) <= st.LastAsOf.Value) ev["late"] = true;
            frozen.Add(ev);
            watchHold.Add((DateTime.Parse((string)ev["received_at"]!, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal), Fmt.Ms(w.Detected), ev, proc));
            SendAlert("confirmed", w.C, ev, proc, w.LastIntact.AddSeconds(-1), w.Detected);
        }
    }

    (DateTime T, Canary C, Dictionary<string, object?> Ev, Proc? P)? MatchEtw(WatchRaw w)
    {
        string[] types = w.Type switch
        {
            "canary_modified" => new[] { "file_write" },
            "canary_renamed" => new[] { "file_rename" },
            _ => new[] { "file_delete", "file_rename" }
        };
        // 2026-12-19 (user decision, M7 run of 2026-12-18 19:07 local): the confirmed alert named the test receiver
        // (PID 1712), whose write to its own file still carried the canary's name, because it was the newest write.
        // (a) a write that ends past the canary's new size cannot be on it and is not a match;
        // (b) the write that raised this canary's unconfirmed alert comes first, after known before unknown.
        unconfirmedUid.TryGetValue(w.C, out var alertUid);
        bool Fits(Dictionary<string, object?> ev) => w.Type != "canary_modified" || w.AfterSize < 0 ||
            !(ev.TryGetValue("offset", out var o) && o is long off && ev.TryGetValue("bytes", out var b) && b is long n && off + n > w.AfterSize);
        var found = canaryEtw.Where(x => x.C == w.C && types.Contains((string)x.Ev["event_type"]!) && !IsArchive(x.Ev) &&
                                         (string)x.Ev["dedup_status"]! == "unique" &&
                                         x.T >= w.LastIntact.AddSeconds(-1) && x.T <= w.Detected.AddMilliseconds(200) && Fits(x.Ev))
                             .OrderBy(x => (string)x.Ev["attribution"]! == "unknown" ? 1 : 0)
                             .ThenBy(x => alertUid != null && (string)x.Ev["event_uid"]! == alertUid ? 0 : 1)
                             .ThenByDescending(x => x.T).ToList();
        return found.Count == 0 ? null : found[0];
    }

    // 2026-12-19 (user decision): FileKey first, FileObject second. The Agent does not read file close events, so a
    // FileObject address keeps its name after the file is closed; cache writes to disk come with an internal FileObject
    // that has no create event and can reuse such an address. In the M7 run of 2026-12-18 19:07 local, 2930 page-sized
    // writes of the test receiver's received.jsonl (same FileKey as its correctly named writes) were sent with the
    // Desktop canary's path. FileKey names follow NameCreate / NameDelete, so they do not go stale that way.
    string? Lookup(ulong fo, ulong fk)
    {
        if (fk != 0 && nameByKey.TryGetValue(fk, out var b)) return b;
        if (fo != 0 && nameByObject.TryGetValue(fo, out var a)) return a;
        return null;
    }

    (Proc? P, string Level, string Method, string? Note) Classify(int pid, DateTime utc)
    {
        if (pid == 4) return (null, "unknown", "none", "system_pid");
        var p = table.Find(pid, utc);
        if (p == null) return (null, "unknown", "none", null);
        if (p.Source == "etw_kernel_process") return (p, "medium", "etw_pid_kernel_process", null);
        return (p, "low", "etw_pid_only", null);
    }

    // ------------------------------------------------------------------- Sysmon events
    // The 14 Sysmon types of the Field Reference (the model's types). Other Sysmon events (for example 25
    // ProcessTampering, 26 FileDeleteDetected, 4/16 service and config state, 255 errors) are not sent: the contract
    // allows no other event_type in v1 (user decision 2026-12-17, after Pair 2 asked about Event 25). They are counted
    // per Event ID and shown in agent.log and the test summary.
    static readonly HashSet<int> SentSysmonIds = new() { 1, 2, 3, 5, 7, 10, 11, 12, 13, 15, 17, 22, 23, 29 };

    string SysmonNotSent() => string.Join(", ", counts.Where(kv => kv.Key.StartsWith("sysmon-not-sent-", StringComparison.Ordinal))
        .OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key["sysmon-not-sent-".Length..]} x{kv.Value}"));

    void HandleSys(RawSys s, DateTime cut)
    {
        if (!SentSysmonIds.Contains(s.Id))
        {
            Count("sysmon-not-sent-" + s.Id.ToString(CultureInfo.InvariantCulture));
            return;
        }
        var ev = Base("sysmon", ++sysNumber, s.Utc, s.Recv, "Microsoft-Windows-Sysmon", s.Id);
        ev["event_type"] = SysType(s.Id);
        ev["rule_name"] = s.D("RuleName") ?? "-";
        ev["pid"] = int.TryParse(s.D("ProcessId"), out var pi) ? pi : -1;
        ev["process_guid"] = s.D("ProcessGuid");
        ev["image"] = s.D("Image");
        ev["attribution"] = "high";
        ev["attribution_method"] = "sysmon_process_guid";
        SysFields(ev, s);

        int pid = (int)ev["pid"]!;
        string? guid = (string?)ev["process_guid"];
        if (pid == agentPid) { Count("excluded-agent-own-sysmon"); return; }   // e.g. the Canary Manager putting a canary back
        if (ProcessTable.NoGuid(guid)) { Count(string.IsNullOrEmpty(guid) ? "sysmon-skipped-no-process" : "sysmon-skipped-zero-guid"); return; }
        if (pid < 0 || ev["image"] == null) { Count("sysmon-skipped-no-process"); return; }
        Count("attr-high");

        if ((s.Id is 23 or 26) && s.D("TargetFilename") is string target)
        {
            var match = recentEtwDeletes.FirstOrDefault(d => Math.Abs((d.T - s.Utc).TotalSeconds) <= 2 &&
                string.Equals(d.Path, target, StringComparison.OrdinalIgnoreCase));
            if (match.Uid != null) { ev["dedup_status"] = "duplicate"; ev["duplicate_of"] = match.Uid; }
        }

        Mark(ev);
        var proc = table.FindForSysmon(pid, s.Utc, guid, (string?)ev["image"])
                   ?? table.FindForSysmon(pid, s.Recv, guid, (string?)ev["image"])   // some Sysmon events carry an old UtcTime
                   ?? table.AddSysmonOnly(pid, s.Utc, guid, (string?)ev["image"]);
        Route(ev, proc, Fmt.Ms(s.Utc), cut);
    }

    static string SysType(int id) => id switch
    {
        1 => "process_create", 2 => "file_creation_time_changed", 3 => "network_connect", 5 => "process_terminate",
        7 => "image_load", 10 => "process_access", 11 => "file_create", 12 => "registry_key_event",
        13 => "registry_value_set", 15 => "file_stream_created", 17 => "pipe_created", 22 => "dns_query",
        23 => "file_delete_archived", 26 => "file_delete_logged", 29 => "file_executable_detected",
        _ => "sysmon_event_" + id.ToString(CultureInfo.InvariantCulture)
    };

    static void SysFields(Dictionary<string, object?> ev, RawSys s)
    {
        void Put(string field, string sysName) { var v = s.D(sysName); if (v != null) ev[field] = v; }
        // Schema v3 types (Field Reference and its sample): numbers as integers, flags as true/false. A value Sysmon
        // wrote in another form is kept as text, so the schema check shows it.
        void PutInt(string field, string sysName)
        {
            var v = s.D(sysName);
            if (v != null) ev[field] = int.TryParse(v.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? (object)n : v;
        }
        // Sysmon writes times as "2019-12-31 22:00:00.000" (UTC); sent as in the Field Reference sample, "2019-12-31T22:00:00.000Z"
        // (Pair 2 asked for this form, 2026-12-17). A value in another form is kept as text.
        void PutTime(string field, string sysName)
        {
            var v = s.D(sysName);
            if (v != null) ev[field] = SysTime(v) is DateTime t ? Fmt.Iso(t) : v;
        }
        // Sysmon can add text after the word, e.g. Archived "false - shredded file with pattern 0x58585858":
        // only the first word is kept (user decision 2026-12-17).
        void PutBool(string field, string sysName)
        {
            var v = s.D(sysName);
            if (v == null) return;
            string w = v.Trim().Split(' ', 2)[0];
            ev[field] = w.Equals("true", StringComparison.OrdinalIgnoreCase) ? (object)true : w.Equals("false", StringComparison.OrdinalIgnoreCase) ? (object)false : v;
        }
        switch (s.Id)
        {
            case 1:
                Put("parent_image", "ParentImage"); Put("parent_process_guid", "ParentProcessGuid"); PutInt("parent_pid", "ParentProcessId");
                Put("command_line", "CommandLine"); Put("parent_command_line", "ParentCommandLine"); Put("user", "User"); Put("integrity_level", "IntegrityLevel");
                if (!ev.ContainsKey("parent_image")) ev["parent_image"] = null;
                break;
            case 2: Put("file_path", "TargetFilename"); PutTime("creation_time_new", "CreationUtcTime"); PutTime("creation_time_previous", "PreviousCreationUtcTime"); break;
            case 3: Put("protocol", "Protocol"); Put("source_ip", "SourceIp"); PutInt("source_port", "SourcePort"); Put("destination_ip", "DestinationIp"); PutInt("destination_port", "DestinationPort"); break;
            case 7: Put("image_loaded", "ImageLoaded"); Put("original_file_name", "OriginalFileName"); PutBool("signed", "Signed"); break;
            case 10:
                ev["image"] = s.D("SourceImage"); ev["process_guid"] = s.D("SourceProcessGUID");
                ev["pid"] = int.TryParse(s.D("SourceProcessId"), out var sp) ? sp : -1;
                Put("target_image", "TargetImage"); Put("target_process_guid", "TargetProcessGUID"); Put("granted_access", "GrantedAccess");
                break;
            case 11: case 29: Put("file_path", "TargetFilename"); break;
            case 12: Put("registry_key", "TargetObject"); Put("registry_event_type", "EventType"); break;
            case 13: Put("registry_key", "TargetObject"); Put("registry_value", "Details"); break;
            case 15: Put("file_path", "TargetFilename"); break;
            case 17:
                Put("pipe_name", "PipeName");
                ev["pipe_is_anonymous"] = string.IsNullOrEmpty(s.D("PipeName")) || s.D("PipeName") == "<Anonymous Pipe>";
                break;
            case 22: Put("query_name", "QueryName"); Put("query_status", "QueryStatus"); Put("query_results", "QueryResults"); break;
            case 23: case 26: Put("file_path", "TargetFilename"); PutBool("is_executable", "IsExecutable"); PutBool("archived", "Archived"); break;
        }
    }

    Dictionary<string, object?> Base(string source, long n, DateTime utc, DateTime recv, string? provider, int? rawId) => new()
    {
        ["event_uid"] = $"{host}-{source}-{n:D6}",
        ["timestamp"] = Fmt.Iso(utc),
        ["received_at"] = Fmt.Iso(recv),
        ["late"] = false,
        ["source"] = source,
        ["provider"] = provider,
        ["raw_event_id"] = rawId,
        ["is_canary"] = false,
        ["dedup_status"] = "unique",
        ["duplicate_of"] = null
    };

    // ------------------------------------------------------------------- routing, counters, batches
    // One stream per guid: batch_id = host:guid:seq must never repeat. If two process entries end up with the
    // same guid (a Sysmon guid learned for the wrong entry), they share the first one's stream.
    MsgStream StreamOf(Proc p)
    {
        if (streams.TryGetValue(p, out var st)) return st;
        string guid = table.GuidOf(p) ?? $"agent-{table.BootStamp}-pid{p.Pid}";
        if (streamByGuid.TryGetValue(guid, out var same))
        {
            Count("stream-shared-guid");
            streams[p] = same;
            return same;
        }
        st = new MsgStream
        {
            P = p,
            Guid = guid,
            GuidSource = p.Guid != null ? "sysmon" : "agent",
            CountedSinceAgentStart = p.Source == "process_list"
        };
        st.Seq = (int)queue.Get("seq:" + st.Guid);
        streams[p] = st;
        streamByGuid[guid] = st;
        return st;
    }

    bool Route(Dictionary<string, object?> ev, Proc? p, DateTime t, DateTime cut)
    {
        var st = p == null ? hostStream : StreamOf(p);
        if (st.Closed)
        {
            Count("event-after-process-end");
            afterEnd.Add($"{ev["event_uid"]} {ev["event_type"]} pid {ev["pid"]} t {ev["timestamp"]} recv {ev["received_at"]} {(ev.TryGetValue("file_path", out var fp) ? fp : "")}");
            return false;
        }
        if (frozen.Remove(ev))
        {
            // built at arrival and already sent in a canary_alert: keep it exactly as sent
            if ((bool)ev["late"]!) Count("late-events");
        }
        else
        {
            if (p != null && (string)ev["source"]! == "etw") ev["process_guid"] = st.Guid;
            if (st.LastAsOf != null && t <= st.LastAsOf.Value) { ev["late"] = true; Count("late-events"); }
        }

        string lvl = (string)ev["attribution"]!;
        string type = (string)ev["event_type"]!;
        string src = (string)ev["source"]!;
        bool unique = (string)ev["dedup_status"]! == "unique";
        bool archive = ev.TryGetValue("note", out var note) && (string?)note == "sysmon_archive";
        bool counted = !archive && (src == "etw" || (src == "sysmon" && (int)ev["raw_event_id"]! == 23 && unique));
        if (counted && p != null && Excluded(p)) { counted = false; Count("not-counted-excluded-image"); }
        // Item 8 (Counter Definitions, file_write "Not counted"): writes to files under the Sysmon archive folder are
        // sent but not counted in file_write, bytes_written and distinct_files_written (user decision 2026-12-18).
        if (counted && type == "file_write" && ev.TryGetValue("file_path", out var wp) && wp is string wps &&
            wps.StartsWith(@"C:\Sysmon\", StringComparison.OrdinalIgnoreCase))
        { counted = false; Count("not-counted-sysmon-archive-write"); }
        if (counted)
        {
            if (type == "file_write" && unique)
            {
                st.Add(t, "file_write", lvl, 1, (string?)ev["file_key"] ?? "(none)");
                st.Add(t, "bytes_written", lvl, Convert.ToInt64(ev["bytes"], CultureInfo.InvariantCulture), null);
            }
            else if (type == "file_rename") st.Add(t, "file_rename", lvl, 1, null);
            else if ((type == "file_delete" || type == "file_delete_archived") && unique) st.Add(t, "file_delete", lvl, 1, null);
        }
        st.Pending.Add(ev);
        pendingOwner[(string)ev["event_uid"]!] = st;
        if (st.Pending.Count >= MaxEvents) Flush(st, cut, "batch_full", st.P == null ? "host_batch" : "process_batch");
        return true;
    }

    void Batcher(DateTime now, DateTime cut, bool final)
    {
        foreach (var st in streams.Values.Distinct().Append(hostStream).ToList())
        {
            if (st.Closed) continue;
            bool ended = st.P?.End != null;
            if (ended && st.EndSeen == null) st.EndSeen = now;
            if (ended && (final || now - st.EndSeen!.Value >= EndWait))
            {
                if (st.Seq > 0 || st.Pending.Count > 0) Flush(st, cut, "process_end", "process_end");
                else st.Closed = true;
                continue;
            }
            if (st.Pending.Count > 0 && (final || now - st.LastFlush >= MaxDelay))
                Flush(st, cut, "max_delay", st.P == null ? "host_batch" : "process_batch");
        }
    }

    void Flush(MsgStream st, DateTime asOf, string reason, string messageType)
    {
        // duplicate_of must point to an event in an earlier batch or the same batch. A duplicate can sit in
        // another stream than its original (e.g. the same write seen in a process and as a System cache
        // flush), so the stream that holds the original is sent first.
        flushing.Add(st);
        foreach (var ev in st.Pending.ToList())
            if (ev["duplicate_of"] is string d && pendingOwner.TryGetValue(d, out var other) && other != st &&
                !other.Closed && other.Pending.Count > 0 && !flushing.Contains(other))
            {
                Count("flushed-first-for-duplicate");
                Flush(other, asOf, "max_delay", other.P == null ? "host_batch" : "process_batch");
            }
        flushing.Remove(st);
        foreach (var ev in st.Pending) pendingOwner.Remove((string)ev["event_uid"]!);
        st.Seq++;
        seqDirty.Add(st.Guid!);
        var m = Envelope(messageType);
        m["batch_id"] = $"{host}:{(st.P == null ? "host" : st.Guid)}:{st.Seq}";
        m["seq"] = st.Seq;
        m["reason"] = reason;
        m["process"] = st.P == null ? null : ProcessObject(st, !st.SentThisRun, messageType == "process_end");
        st.SentThisRun = true;
        m["events"] = st.Pending.Select(Strip).ToList();
        // 2026-12-19: last_window is also null when the window overlaps an ETW outage; incomplete once ETW was down
        bool etwCovered = EtwWindowCovered(asOf);
        m["process_stats"] = st.Snapshot(asOf, lostNow > 0 || etwEverDown, Fmt.Iso(agentStart), asOf.AddSeconds(-MsgStream.WindowSeconds) >= agentStart && etwCovered);
        if (asOf.AddSeconds(-MsgStream.WindowSeconds) < agentStart) Count("window-null-agent-start");
        else if (!etwCovered) Count("window-null-etw-down");
        st.Pending.Clear();
        st.LastAsOf = asOf;
        st.LastFlush = DateTime.UtcNow;
        if (messageType == "process_end") st.Closed = true;
        lock (messages) messages.Add(m);
        Interlocked.Increment(ref messagesMade);
    }

    Dictionary<string, object?> Envelope(string type) => new()
    {
        ["schema_version"] = 3,
        ["message_type"] = type,
        ["host_id"] = host,
        ["agent_version"] = AgentVersion,
        ["sent_at"] = Fmt.Iso(DateTime.UtcNow)
    };

    Dictionary<string, object?> ProcessObject(MsgStream st, bool full, bool ended)
    {
        var p = st.P!;
        var parent = table.FindParent(p);
        string? image = p.Image == null ? null : dev.ToDos(p.Image);
        string? parentImage = p.ParentImage ?? (parent?.Image == null ? null : dev.ToDos(parent.Image));
        string info = p.LinkedToSysmonEvent1 ? "sysmon_event_1" : p.Source;
        var o = new Dictionary<string, object?> { ["guid"] = st.Guid, ["guid_source"] = st.GuidSource, ["pid"] = p.Pid };
        if (full)
        {
            o["sequence_number"] = p.Seq == 0 ? null : p.Seq;
            o["image"] = image;
            o["parent_image"] = parentImage;
            o["parent_guid"] = p.ParentGuid ?? (parent == null ? null : table.GuidOf(parent));
            o["parent_pid"] = p.ParentPid == 0 ? null : p.ParentPid;
            o["parent_sequence_number"] = p.ParentSeq == 0 ? null : p.ParentSeq;
            o["process_name"] = image == null ? null : Path.GetFileName(image);
            o["parent_name"] = parentImage == null ? null : Path.GetFileName(parentImage);
            o["command_line"] = p.CommandLine;
            o["user"] = p.User;
            o["integrity_level"] = p.Integrity;
            o["start_time"] = p.Start == null ? null : Fmt.Iso(p.Start.Value);
            o["end_time"] = null;
            o["exit_code"] = null;
            o["process_info_source"] = info;
            o["status"] = "running";
        }
        else
        {
            o["image"] = image;
            o["parent_image"] = parentImage;
            o["process_info_source"] = info;
            o["status"] = "running";
        }
        if (ended)
        {
            o["status"] = "terminated";
            o["end_time"] = p.End == null ? null : Fmt.Iso(p.End.Value);
            o["exit_code"] = p.ExitCode;
        }
        return o;
    }

    static Dictionary<string, object?> Strip(Dictionary<string, object?> e)
    {
        var o = new Dictionary<string, object?>();
        foreach (var k in Order) if (e.TryGetValue(k, out var v)) o[k] = v;
        foreach (var kv in e) if (!o.ContainsKey(kv.Key) && Array.IndexOf(Tail, kv.Key) < 0) o[kv.Key] = kv.Value;
        foreach (var k in Tail) if (e.TryGetValue(k, out var v)) o[k] = v;
        return o;
    }

    // Writes the new messages and the current numbers to the queue in one transaction.
    void Commit()
    {
        // M7: the messages count as committed only after the queue took them. If the database is locked
        // (SQLite busy), nothing is lost: the same messages and numbers are tried again next round.
        List<Dictionary<string, object?>> fresh;
        int upTo;
        lock (messages) { upTo = messages.Count; fresh = messages.Skip(committed).Take(upTo - committed).ToList(); }
        if (fresh.Count == 0 && seqDirty.Count == 0) return;
        var rows = fresh.Select(m => (Id: MsgId(m), Kind: (string)m["message_type"]!, Body: JsonSerializer.Serialize(m, JsonOpts))).ToList();
        var state = new Dictionary<string, long>
        {
            ["n:etw"] = etwNumber, ["n:sysmon"] = sysNumber, ["n:watchdog"] = wdNumber, ["n:system"] = systemNumber, ["n:alert"] = alertNumber, ["n:heartbeat"] = hbNumber,
            ["boot:tick"] = Environment.TickCount64   // boot-time finding: time since boot at the last commit
        };
        foreach (var g in seqDirty)
        {
            var st = g == "host" ? hostStream : streamByGuid.GetValueOrDefault(g);
            if (st != null) state["seq:" + g] = st.Seq;
        }
        long first, last;
        try { (first, last) = queue.Append(rows, state); }
        catch (SqliteException ex)
        {
            Count("queue-commit-busy");
            if (C("queue-commit-busy") == 1) Log($"Queue busy, messages kept and tried again: {ex.Message}");
            return;
        }
        seqDirty.Clear();
        lock (messages) committed = upTo;
        if (first > 0) { if (firstQueueId < 0) firstQueueId = first; lastQueueId = last; }
        if (++commits % 20 == 0)
            try { queue.EnforceLimit(); } catch (SqliteException) { Count("queue-limit-busy"); }   // checked again 20 rounds later
        if (Timed) return;   // a test run keeps every message for its report

        if (set.LocalCopy && rows.Count > 0)
        {
            try
            {
                Directory.CreateDirectory(set.LocalCopyDir);
                string f = Path.Combine(set.LocalCopyDir, $"messages-{DateTime.UtcNow:yyyyMMdd-HH}.jsonl");
                File.AppendAllLines(f, rows.Select(r => r.Body));
            }
            catch (Exception ex) { Count("local-copy-error"); if (C("local-copy-error") == 1) Log($"Local copy failed: {ex.Message}"); }
        }
        // Outside test runs only the messages the next heartbeat still has to count stay in memory.
        lock (messages)
        {
            int drop = Math.Min(committed, hbFrom);
            if (drop > 0) { messages.RemoveRange(0, drop); committed -= drop; hbFrom -= drop; }
        }
    }

    // Item 9 (2026-12-18): the local copy folder is opened to SYSTEM and Administrators only (as the canary store),
    // since the messages hold file names and command lines. Files already in it take the new rights.
    void PrepareLocalCopy()
    {
        try
        {
            Directory.CreateDirectory(set.LocalCopyDir);
            var sec = new System.Security.AccessControl.DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { System.Security.Principal.WellKnownSidType.LocalSystemSid, System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid })
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(sid, null),
                    System.Security.AccessControl.FileSystemRights.FullControl,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Allow));
            new DirectoryInfo(set.LocalCopyDir).SetAccessControl(sec);
            Log($"Local copy folder {set.LocalCopyDir}: SYSTEM and Administrators only");
        }
        catch (Exception ex) { Count("local-copy-acl-error"); Log($"Local copy folder {set.LocalCopyDir}: rights not set: {ex.Message}"); }
    }

    // Item 9: past local_copy_max_mb the oldest hourly files are removed until the folder is under the limit
    // (user decision 2026-12-18: keep the newest; the same messages are also sent). The file of the current hour
    // is never removed. Checked at start and at every heartbeat.
    void TrimLocalCopy()
    {
        try
        {
            if (!Directory.Exists(set.LocalCopyDir)) return;
            long limit = set.LocalCopyMaxMb * 1024 * 1024;
            string current = $"messages-{DateTime.UtcNow:yyyyMMdd-HH}.jsonl";
            var files = new DirectoryInfo(set.LocalCopyDir).GetFiles("messages-*.jsonl").OrderBy(f => f.Name, StringComparer.Ordinal).ToList();
            long total = files.Sum(f => f.Length), freed = 0;
            int removed = 0;
            foreach (var f in files)
            {
                if (total - freed <= limit) break;
                if (string.Equals(f.Name, current, StringComparison.OrdinalIgnoreCase)) continue;
                long len = f.Length;
                try { f.Delete(); freed += len; removed++; }
                catch (Exception ex) { Count("local-copy-trim-error"); Log($"Local copy: {f.Name} not removed: {ex.Message}"); }
            }
            if (removed > 0)
            {
                counts.AddOrUpdate("local-copy-files-removed", removed, (_, v) => v + removed);
                Log($"Local copy over {set.LocalCopyMaxMb} MB: removed the {removed} oldest files ({freed / 1048576} MB); now {(total - freed) / 1048576} MB");
            }
        }
        catch (Exception ex) { Count("local-copy-trim-error"); Log($"Local copy limit check: {ex.Message}"); }
    }

    // Long-running modes: keep the in-memory tables from growing without end.
    void Housekeep(DateTime now)
    {
        if (Timed) return;
        try { queue.Housekeep(); } catch (Exception ex) { Log($"Queue housekeeping: {ex.Message}"); }
        if (set.LocalCopy) TrimLocalCopy();
        var old = now.AddMinutes(-10);
        foreach (var st in streams.Where(kv => kv.Value.Closed && kv.Key.End != null && kv.Key.End < old).Select(kv => kv.Key).ToList()) streams.Remove(st);
        foreach (var g in streamByGuid.Where(kv => kv.Value.Closed && !streams.ContainsValue(kv.Value)).Select(kv => kv.Key).ToList()) streamByGuid.Remove(g);
        int pruned = table.Prune(old, streams.Keys.ToHashSet());
        if (etwLatencyMs.Count > 100_000) etwLatencyMs.RemoveRange(0, etwLatencyMs.Count - 10_000);
        if (afterEnd.Count > 1000) afterEnd.RemoveRange(0, afterEnd.Count - 100);
        if (canaryLog.Count > 1000) canaryLog.RemoveRange(0, canaryLog.Count - 100);
        foreach (var map in new[] { nameByObject, nameByKey, earlyByObject, earlyByKey })
            if (map.Count > 2_000_000) { map.Clear(); Count("name-map-cleared"); }
        // M7: memory spikes. Working set alone mixes live data, garbage not yet collected and native memory,
        // so the line also shows the .NET heap now, what was still in use after the last collection, the
        // large-object part of it, how many full collections ran, and the messages kept until the next heartbeat.
        var gi = GC.GetGCMemoryInfo(GCKind.Any);
        long heapNowMb = GC.GetTotalMemory(false) / 1048576;
        long liveMb = (gi.HeapSizeBytes - gi.FragmentedBytes) / 1048576;
        long lohMb = gi.GenerationInfo.Length > 3 ? gi.GenerationInfo[3].SizeAfterBytes / 1048576 : 0;
        int inMemory; long eventsInMemory = 0;
        lock (messages)
        {
            inMemory = messages.Count;
            foreach (var m in messages) if (m.TryGetValue("events", out var evs) && evs is List<Dictionary<string, object?>> l) eventsInMemory += l.Count;
        }
        long streamPending = streams.Values.Distinct().Sum(st => (long)st.Pending.Count) + hostStream.Pending.Count;
        Log($"Heartbeat {hbNumber}: Sysmon events skipped (zero guid {C("sysmon-skipped-zero-guid")}, no process {C("sysmon-skipped-no-process")}), shared guid {C("stream-shared-guid")}, not counted (excluded programs) {C("not-counted-excluded-image")}, Sysmon archive writes not counted {C("not-counted-sysmon-archive-write")}, names forgotten {C("name-forgotten-namedelete")}/{C("name-forgotten-create-without-name")}; streams {streamByGuid.Count}, processes {table.All.Count()} (pruned {pruned}), queue pending {lastPending}, " +
            $"memory {Environment.WorkingSet / 1048576} MB, ETW lost {lostNow}, ETW session stops {etwStops} ({(Interlocked.Read(ref etwDownSinceTicks) != 0 ? "down now" : "running")}), Sysmon records missed {Interlocked.Read(ref sysDropped)}, Sysmon types not sent ({SysmonNotSent()}), receiver {sender?.ReceiverStatus}, queue busy (sender {sender?.DbErrors ?? 0}, commit {C("queue-commit-busy")}, heartbeat {C("heartbeat-busy")}); " +
            $"gc: heap now {heapNowMb} MB, in use after last gc {liveMb} MB, large objects {lohMb} MB, full gcs {GC.CollectionCount(2)}, messages in memory {inMemory}; " +
            $"tables: events in messages {eventsInMemory}, arriving etw {etwIn.Count} sysmon {sysIn.Count}, held etw {etwHold.Count} sysmon {sysHold.Count}, " +
            $"waiting in streams {streamPending}, names {nameByObject.Count + nameByKey.Count}, early names {earlyByObject.Count + earlyByKey.Count}, " +
            $"write keys {lastWrite.Count}, early canary writes {earlyCanaryWrites.Count}, event owners {pendingOwner.Count}");
    }

    static readonly JsonSerializerOptions JsonOpts = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, WriteIndented = false };

    static string MsgId(Dictionary<string, object?> m) => (string)(m.GetValueOrDefault("batch_id") ?? m.GetValueOrDefault("alert_id") ?? m.GetValueOrDefault("heartbeat_id"))!;

    // SHA-256 of the Sysmon configuration in use, as Sysmon itself records it when a configuration is loaded
    // (registry ConfigHash = "SHA256=<hex>"; the Field Reference sample carries this same value). Read at every
    // heartbeat, so a configuration change shows at once. null when the value is missing or not SHA-256.
    static string? SysmonConfigSha256()
    {
        try
        {
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters");
            if (k?.GetValue("ConfigHash") is not string v) return null;
            foreach (var part in v.Split(','))
            {
                var kv = part.Trim().Split('=', 2);
                if (kv.Length == 2 && kv[0].Equals("SHA256", StringComparison.OrdinalIgnoreCase) && kv[1].Length == 64 &&
                    kv[1].All(Uri.IsHexDigit)) return kv[1].ToUpperInvariant();
            }
            return null;
        }
        catch (Exception) { return null; }
    }

    // A heartbeat covers the period since the previous one (Field Reference: totals are for the period).
    void WriteHeartbeat(int lost, DateTime now)
    {
        List<Dictionary<string, object?>> period;
        lock (messages) { period = messages.Skip(hbFrom).ToList(); }
        var batches = period.Where(m => (string)m["message_type"]! is "process_batch" or "process_end" or "host_batch").ToList();
        var all = batches.SelectMany(m => (List<Dictionary<string, object?>>)m["events"]!).ToList();
        var byType = new Dictionary<string, int>();
        foreach (var m in period) { var t = (string)m["message_type"]!; byType[t] = byType.TryGetValue(t, out var v) ? v + 1 : 1; }
        var bySource = all.GroupBy(e => (string)e["source"]!).ToDictionary(g => g.Key, g => g.Count());
        var q = queue.Stats();
        string etwStatus = EtwStatusForHeartbeat(now, hbPeriodStart);   // first: an ongoing outage adds its range
        var etwRanges = Ranges(etwLoss);
        var hb = Envelope("heartbeat");
        hb["heartbeat_id"] = $"{host}:heartbeat:{++hbNumber}";
        hb["interval_seconds"] = set.HeartbeatSeconds;
        hb["period"] = new Dictionary<string, object?> { ["from"] = Fmt.Iso(hbPeriodStart), ["to"] = hb["sent_at"] };
        hb["agent_start"] = Fmt.Iso(agentStart);
        hb["boot_time"] = Fmt.Iso(bootUtc);
        hb["clock"] = new Dictionary<string, object?> { ["clock_changes_in_period"] = all.Count(e => (string)e["event_type"]! == "clock_changed"), ["backend_offset_ms"] = null };
        hb["sources"] = new Dictionary<string, object?>
        {
            ["sysmon"] = new Dictionary<string, object?> { ["status"] = "running", ["dropped_events"] = Interlocked.Read(ref sysDropped), ["loss_ranges"] = Ranges(sysLoss), ["config_sha256"] = SysmonConfigSha256() },
            ["etw_kernel_file"] = new Dictionary<string, object?> { ["status"] = etwStatus, ["dropped_events"] = lost, ["loss_ranges"] = etwRanges },
            ["etw_kernel_process"] = new Dictionary<string, object?> { ["status"] = etwStatus, ["dropped_events"] = lost, ["loss_ranges"] = etwRanges },
            ["watchdog"] = new Dictionary<string, object?>
            {
                ["status"] = canaries.Count == 0 ? "stopped" : watchdog?.Errors > 0 ? "degraded" : "running",
                ["canary_count"] = canaries.Count,
                ["canaries_intact"] = canaries.Count(c => c.Intact),
                ["dropped_events"] = 0,
                ["loss_ranges"] = new List<object>()
            }
        };
        hb["queue"] = new Dictionary<string, object?>
        {
            ["pending_messages"] = q.Pending,
            ["oldest_pending_at"] = q.OldestPending,
            ["disk_bytes"] = q.DiskBytes,
            ["set_aside_messages"] = q.SetAside,       // rejected by the receiver 3 times; kept on disk, not sent
            ["dropped_batches"] = q.Dropped            // removed because the queue passed its size limit
        };
        hb["totals"] = new Dictionary<string, object?>
        {
            ["messages_by_type"] = byType,
            ["events_by_source"] = bySource,
            ["events_total"] = all.Count,
            ["duplicate_events"] = all.Count(e => (string)e["dedup_status"]! == "duplicate"),
            ["corroborating_events"] = all.Count(e => (string)e["dedup_status"]! == "corroborating"),
            ["late_events"] = all.Count(e => (bool)e["late"]!),
            ["unattributed_events"] = all.Count(e => (string)e["attribution"]! == "unknown")
        };
        hb["settings"] = new Dictionary<string, object?>
        {
            ["batch_max_delay_ms"] = 500, ["batch_max_events"] = MaxEvents, ["window_seconds"] = MsgStream.WindowSeconds,
            ["read_events_enabled"] = false, ["local_copy_enabled"] = Timed || set.LocalCopy,
            ["hold_ms"] = (long)Hold.TotalMilliseconds, ["flush_ms"] = set.FlushMs   // 2026-12-18: Pair 2 asked for them (user decision)
        };
        lock (messages) { messages.Add(hb); hbFrom = messages.Count; }
        Interlocked.Increment(ref messagesMade);
        lastPending = q.Pending;
        hbPeriodStart = DateTime.ParseExact((string)hb["sent_at"]!, "yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
    }

    // ------------------------------------------------------------------- report and self-test checks
    int Report(string stamp, double secs, int lost, SelfTest? t)
    {
        List<Dictionary<string, object?>> msgs; lock (messages) msgs = messages.ToList();
        string jsonPath = Path.Combine(outDir, $"m5-messages-{stamp}.json");
        string sumPath = Path.Combine(outDir, $"m5-summary-{stamp}.txt");
        var opts = new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, WriteIndented = false };
        var doc = new Dictionary<string, object?>
        {
            ["schema_version"] = 3,
            ["sample"] = $"Ravyn Agent {AgentVersion} live run on {host}, {DateTime.Now:yyyy-MM-dd HH:mm}. One message per element.",
            ["messages"] = msgs
        };
        File.WriteAllText(jsonPath, JsonSerializer.Serialize(doc, opts), new UTF8Encoding(false));

        var batches = msgs.Where(m => (string)m["message_type"]! is "process_batch" or "process_end" or "host_batch").ToList();
        static List<Dictionary<string, object?>> Events(Dictionary<string, object?> m) => (List<Dictionary<string, object?>>)m["events"]!;
        static Dictionary<string, object?>? ProcOf(Dictionary<string, object?> m) => m["process"] as Dictionary<string, object?>;
        static Dictionary<string, object?> Stats(Dictionary<string, object?> m) => (Dictionary<string, object?>)m["process_stats"]!;
        static long Ctr(Dictionary<string, object?> m, string scope, string key, string level) =>
            ((Dictionary<string, Dictionary<string, long>>)Stats(m)[scope]!)[key][level];

        var sb = new StringBuilder();
        sb.AppendLine($"Ravyn Agent M6 summary  {DateTime.Now:yyyy-MM-dd HH:mm:ss}  host {host}");
        sb.AppendLine($"Duration {secs:F1} s   messages {msgs.Count}   batch events {batches.Sum(m => Events(m).Count)}   ETW lost {lost}   Sysmon records missed {Interlocked.Read(ref sysDropped)}   Sysmon types not sent: {(SysmonNotSent() is { Length: > 0 } ns ? ns : "none")}");
        foreach (var g in msgs.GroupBy(m => (string)m["message_type"]!).OrderBy(g => g.Key))
            sb.AppendLine($"  {g.Key,-14} {g.Count(),6}");
        sb.AppendLine($"  batch_full     {batches.Count(m => (string)m["reason"]! == "batch_full"),6}");
        sb.AppendLine($"Streams: {streamByGuid.Count} processes + host (shared guid {C("stream-shared-guid")}, Sysmon zero guid skipped {C("sysmon-skipped-zero-guid")})   late events {C("late-events")}   events after process end {C("event-after-process-end")}   not counted (excluded programs) {C("not-counted-excluded-image")}, Sysmon archive writes not counted {C("not-counted-sysmon-archive-write")}   snapshots with last_window null (Agent start) {C("window-null-agent-start")}   names forgotten (NameDelete {C("name-forgotten-namedelete")}, create without name {C("name-forgotten-create-without-name")})");
        sb.AppendLine($"ETW session: stopped {etwStops} times, down {etwDownSeconds:F0} s in all{(Interlocked.Read(ref etwDownSinceTicks) != 0 ? " (still down at the end)" : "")}; snapshots with last_window null (ETW down) {C("window-null-etw-down")}; name tables refilled {C("name-tables-reset-etw-restart")}");
        sb.AppendLine($"Writes without a file name: {C("write-no-name")} of {C("write-named") + C("write-no-name")}   reads without a name: {C("read-no-name")} of {C("read-named") + C("read-no-name")}");
        sb.AppendLine($"Paging writes (IOFlags 0x2): by System {C("write-paging-system")}, in a process's own context {C("write-paging-in-process")}");
        if (etwLatencyMs.Count > 0)
        {
            var lat = etwLatencyMs.OrderBy(x => x).ToList();
            double P(double q) => lat[Math.Min(lat.Count - 1, (int)(q * lat.Count))];
            sb.AppendLine($"ETW delivery delay (received - happened): median {P(0.5):F0} ms, 95% {P(0.95):F0} ms, 99% {P(0.99):F0} ms, max {lat[^1]:F0} ms; hold window {Hold.TotalMilliseconds:F0} ms; ETW flush {(set.FlushMs > 0 ? "every " + set.FlushMs + " ms" : "off")}");
        }
        int lateN = batches.Sum(m => Events(m).Count(e => (bool)e["late"]!)), allN = batches.Sum(m => Events(m).Count);
        sb.AppendLine($"Late events: {lateN} of {allN} ({(allN == 0 ? 0 : 100.0 * lateN / allN):F1}%)");
        foreach (var a in afterEnd) sb.AppendLine($"  dropped after process_end: {a}");
        sb.AppendLine();

        bool ok = true;
        void Check(bool required, bool pass, string text)
        {
            sb.AppendLine($"[{(pass ? "PASS" : required ? "FAIL" : "INFO")}] {text}");
            if (required && !pass) ok = false;
        }

        Check(true, lost == 0, $"No lost ETW events (lost = {lost})");
        var uids = batches.SelectMany(Events).Select(e => (string)e["event_uid"]!).ToList();
        var batchIndex = new Dictionary<string, int>();
        for (int i = 0; i < batches.Count; i++) foreach (var e in Events(batches[i])) batchIndex[(string)e["event_uid"]!] = i;
        var forward = batches.SelectMany(Events).Where(e => e["duplicate_of"] is string d &&
            (!batchIndex.TryGetValue(d, out var di) || di > batchIndex[(string)e["event_uid"]!])).Select(e => (string)e["event_uid"]!).ToList();
        foreach (var f in forward.Take(10)) sb.AppendLine($"  duplicate_of points to a later batch or is missing: {f}");
        Check(true, forward.Count == 0, $"duplicate_of points to an earlier or the same batch ({C("flushed-first-for-duplicate")} batches sent early to keep this)");
        Check(true, uids.Distinct().Count() == uids.Count, $"event_uid unique across {uids.Count} batch events");
        bool times = batches.All(m => Events(m).All(e =>
            string.CompareOrdinal((string)e["received_at"]!, (string)Stats(m)["as_of"]!) <= 0 &&
            string.CompareOrdinal((string)e["timestamp"]!, (string)e["received_at"]!) <= 0));
        Check(true, times, "Every event: timestamp <= received_at <= as_of of its batch");
        Check(true, batches.Where(m => ProcOf(m) == null).All(m => Events(m).All(e => (string)e["attribution"]! == "unknown")), "Host batches hold only unknown events");
        Check(true, batches.Where(m => ProcOf(m) != null).All(m => Events(m).All(e => (string)e["attribution"]! != "unknown")), "Process batches hold no unknown events");
        // seq may continue an earlier run of the Agent (same process guid), so it must be consecutive, not start at 1
        var seqOk = batches.GroupBy(m => ProcOf(m) == null ? "host" : (string)ProcOf(m)!["guid"]!)
            .All(g => { var q = g.Select(m => (int)m["seq"]!).ToList();
                        return q.SequenceEqual(Enumerable.Range(q[0], q.Count)) &&
                               g.Take(g.Count() - 1).All(m => (string)m["message_type"]! != "process_end"); });
        Check(true, seqOk, "seq is consecutive in every stream (it may continue an earlier run), process_end only last");
        Check(true, batches.Where(m => ProcOf(m) != null).All(m => MsgStream.Keys.All(k => Ctr(m, "since_process_start", k, "unknown") == 0)),
            "Process snapshots count nothing as unknown");

        if (t != null)
        {
            var wm = batches.Where(m => ProcOf(m) is { } p && Convert.ToInt32(p["pid"]) == t.WriterPid).ToList();
            Check(true, wm.Count > 0, $"Writer stream has {wm.Count} messages");
            if (wm.Count > 0)
            {
                var last = wm[^1];
                var lp = ProcOf(last)!;
                Check(true, (string)last["message_type"]! == "process_end" && (string?)lp["status"] == "terminated" && lp["exit_code"] is int ec && ec == 0,
                    $"Writer ends with process_end, terminated, exit code {lp.GetValueOrDefault("exit_code")}");
                Check(true, (bool)Stats(last)["counted_since_agent_start"]! == false, "Writer counted from its own start (counted_since_agent_start = false)");
                string Exp(string key, long want) { long got = Ctr(last, "since_process_start", key, "medium"); return $"{key} {got} (expected {want})"; }
                bool Eq(string key, long want) => Ctr(last, "since_process_start", key, "medium") == want;
                var wEvents = wm.SelectMany(Events).Where(e => (string)e["event_type"]! == "file_write" && (string)e["dedup_status"]! == "unique").ToList();
                var onMarker = wEvents.Where(e => string.Equals((string?)e["file_path"], t.P1, StringComparison.OrdinalIgnoreCase)).Select(e => Convert.ToInt64(e["bytes"])).OrderBy(x => x).ToList();
                Check(true, onMarker.SequenceEqual(new long[] { 1111, 2222, 3333 }), $"Writer writes on the marker file: {string.Join(", ", onMarker)} (expected 1111, 2222, 3333)");
                Check(true, Ctr(last, "since_process_start", "file_write", "medium") == wEvents.Count &&
                            Ctr(last, "since_process_start", "bytes_written", "medium") == wEvents.Sum(e => Convert.ToInt64(e["bytes"])),
                    $"Writer counters equal its unique write events ({wEvents.Count} writes, {wEvents.Sum(e => Convert.ToInt64(e["bytes"]))} bytes)");
                foreach (var g in wEvents.Where(e => !string.Equals((string?)e["file_path"], t.P1, StringComparison.OrdinalIgnoreCase)).GroupBy(e => (string?)e["file_path"] ?? "(no name)"))
                    sb.AppendLine($"  writer also wrote: {g.Key} x{g.Count()} ({g.Sum(e => Convert.ToInt64(e["bytes"]))} bytes)");
                Check(false, Eq("file_write", 3) && Eq("bytes_written", 6666) && Eq("distinct_files_written", 1),
                    $"Writer writes only the marker: {Exp("file_write", 3)}, {Exp("bytes_written", 6666)}, {Exp("distinct_files_written", 1)}");
                Check(true, Eq("file_rename", 1) && Eq("file_delete", 1), $"Writer: {Exp("file_rename", 1)}, {Exp("file_delete", 1)} (the Sysmon 23 copy is not counted)");
                long reads = Ctr(last, "since_process_start", "file_read", "medium"), rbytes = Ctr(last, "since_process_start", "bytes_read", "medium");
                Check(true, reads >= 1 && rbytes >= 6666, $"Writer reads counted: {reads} reads, {rbytes} bytes (marker read is 6666 bytes; .NET start-up reads add more)");
                Check(true, MsgStream.Keys.All(k => Ctr(last, "since_process_start", k, "high") == 0), "Writer high-level counters are 0 (Sysmon delete is a duplicate)");
                var firstP = ProcOf(wm[0])!;
                Check(true, firstP.ContainsKey("sequence_number") && Convert.ToUInt64(firstP["sequence_number"]) == t.WriterSeqFromQuery,
                    $"First writer message carries the full process object (sequence number {firstP.GetValueOrDefault("sequence_number")}, parent {firstP.GetValueOrDefault("parent_name")})");
            }
            var hostMsgs = batches.Where(m => ProcOf(m) == null).ToList();
            Check(true, hostMsgs.Count == 0 || hostMsgs.All(m => (bool)Stats(m)["counted_since_agent_start"]!), $"Host batches ({hostMsgs.Count}) counted since Agent start");
        }

        CanaryChecks(sb, msgs, batches, Check, opts);
        QueueChecks(sb, msgs, batches, Check);

        sb.AppendLine();
        sb.AppendLine($"File: {jsonPath}");
        sb.AppendLine(ok ? "RESULT: ALL REQUIRED CHECKS PASSED" : "RESULT: SOME CHECKS FAILED");
        File.WriteAllText(sumPath, sb.ToString());
        Console.WriteLine(sb.ToString());
        Console.WriteLine($"Summary saved: {sumPath}");
        return ok ? 0 : 1;
    }
    // ------------------------------------------------------------------- M4 canary checks
    void CanaryChecks(StringBuilder sb, List<Dictionary<string, object?>> msgs, List<Dictionary<string, object?>> batches,
        Action<bool, bool, string> Check, JsonSerializerOptions opts)
    {
        static List<Dictionary<string, object?>> Events(Dictionary<string, object?> m) => (List<Dictionary<string, object?>>)m["events"]!;
        static string S(Dictionary<string, object?> e, string k) => e.TryGetValue(k, out var v) && v != null ? Convert.ToString(v, CultureInfo.InvariantCulture)! : "";
        static long L(Dictionary<string, object?> e, string k) => e.TryGetValue(k, out var v) && v != null ? Convert.ToInt64(v, CultureInfo.InvariantCulture) : -1;
        static DateTime T(string iso) => DateTime.ParseExact(iso, "yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);

        var alerts = msgs.Where(m => (string)m["message_type"]! == "canary_alert").ToList();
        var copy = new Dictionary<string, (Dictionary<string, object?> E, Dictionary<string, object?> M)>();
        foreach (var m in batches) foreach (var e in Events(m)) copy[(string)e["event_uid"]!] = (e, m);

        sb.AppendLine();
        sb.AppendLine($"Canaries: {manifestNote}");
        foreach (var c in canaries)
            sb.AppendLine($"  {c.Id}  {c.Path}  start: {(c.Gone && !c.Changed ? "missing" : c.IntactAtStart ? "intact" : "changed since manifest")}  end: {(c.Intact ? "intact" : c.Gone ? "gone" : "changed")}");
        sb.AppendLine($"Canary alerts: {alerts.Count} (unconfirmed {C("canary-alert-unconfirmed")}, confirmed {C("canary-alert-confirmed")})   " +
                      $"ETW canary events: early {C("canary-detected-early")}, late {C("canary-detected-late")}   point B suppressed {C("canary-pointb-suppressed")}   Watchdog errors {watchdog?.Errors ?? 0}");
        foreach (var line in canaryLog) sb.AppendLine("  " + line);

        // rules for every alert, whatever the run
        bool equal = true, present = true, isCanary = true, flags = true, ahead = true;
        var leads = new List<double>();
        foreach (var a in alerts)
        {
            var e = Events(a)[0];
            string uid = (string)e["event_uid"]!;
            if (!copy.TryGetValue(uid, out var bc)) { present = false; sb.AppendLine($"  alert event not in any batch: {uid}"); continue; }
            if (JsonSerializer.Serialize(e, opts) != JsonSerializer.Serialize(bc.E, opts)) { equal = false; sb.AppendLine($"  alert event differs from batch copy: {uid}"); }
            if (!(e["is_canary"] is true)) isCanary = false;
            bool conf = (string)a["confirmation"]! == "confirmed";
            if (conf != (e.TryGetValue("canary_confirmed", out var cc) && cc is true) || conf != (S(e, "source") == "watchdog")) flags = false;
            double lead = (T((string)bc.M["sent_at"]!) - T((string)a["sent_at"]!)).TotalMilliseconds;
            if (lead < 0) ahead = false; else leads.Add(lead);
        }
        Check(true, present, $"Every alert event is also in a batch ({alerts.Count} alerts)");
        Check(true, equal, "Every alert event is identical to its batch copy");
        Check(true, isCanary && flags, "Alert events are canary events; unconfirmed = ETW, confirmed = Watchdog");
        Check(true, ahead, "Every alert was sent before the batch that carries its event");
        if (leads.Count > 0) { leads.Sort(); sb.AppendLine($"  alert lead over its batch: median {leads[leads.Count / 2]:F0} ms, min {leads[0]:F0} ms, max {leads[^1]:F0} ms"); }
        bool noB = alerts.Where(a => (string)a["confirmation"]! == "unconfirmed").Select(a => Events(a)[0])
            .All(e => !(S(e, "event_type") == "file_write" && L(e, "bytes") % 4096 == 0 && canaries.Any(c => c.Id == S(e, "canary_id") && L(e, "bytes") > c.ManifestSize)));
        Check(true, noB, "No early alert for a write covered by point B (whole 4 KB pages, larger than the canary)");
        var wd = alerts.Where(a => (string)a["confirmation"]! == "confirmed").Select(a => Events(a)[0]).ToList();
        foreach (var e in wd.Where(e => S(e, "duplicate_of") != "" && copy.ContainsKey(S(e, "duplicate_of"))))
            sb.AppendLine($"  Watchdog {S(e, "event_type")} detected {(T(S(e, "detected_utc")) - T(S(copy[S(e, "duplicate_of")].E, "timestamp"))).TotalMilliseconds:F0} ms after the ETW operation");

        if (canaryTest == null) return;
        var t = canaryTest;

        // The real manifest is only read here (format check), never watched or changed by the self-test.
        try
        {
            var real = CanaryManifest.Load(CanaryManifest.DefaultPath);
            sb.AppendLine($"Real manifest (read only): {real.Count} canaries in {CanaryManifest.DefaultPath}");
            foreach (var c in real)
            {
                string state = !File.Exists(c.Path) ? "missing" : Watchdog.Hash(c.Path) is string h && string.Equals(h, c.ManifestSha, StringComparison.OrdinalIgnoreCase) ? "intact" : "changed since manifest";
                sb.AppendLine($"  {c.Id}  {c.Path}  size {c.ManifestSize}  sha256 {(c.ManifestSha.Length >= 12 ? c.ManifestSha[..12] + "..." : "(none)")}  {state}");
            }
        }
        catch (Exception ex) { sb.AppendLine($"Real manifest (read only): not read - {ex.Message}"); }

        sb.AppendLine($"Canary self-test writer PID {t.WriterPid}");
        Check(true, canaries.Count == 4 && canaries.All(c => c.IntactAtStart), $"Test manifest: {canaries.Count} canaries loaded, all intact at start");

        var un = alerts.Where(a => (string)a["confirmation"]! == "unconfirmed").ToList();
        Dictionary<string, object?>? Un(string path, string type, Func<Dictionary<string, object?>, bool>? more = null) =>
            un.Select(a => Events(a)[0]).FirstOrDefault(e => S(e, "event_type") == type && L(e, "pid") == t.WriterPid &&
                (string.Equals(S(e, "file_path"), path, StringComparison.OrdinalIgnoreCase) || string.Equals(S(e, "new_file_path"), path, StringComparison.OrdinalIgnoreCase)) && (more == null || more(e)));
        Dictionary<string, object?>? Wd(string path, string type) =>
            wd.FirstOrDefault(e => S(e, "event_type") == type && string.Equals(S(e, "file_path"), path, StringComparison.OrdinalIgnoreCase));

        // A: Notepad-like save (truncate, one 995-byte write)
        var aw = Un(t.A, "file_write", e => L(e, "bytes") == CanaryTest.SaveBytes);
        Check(true, aw != null && S(aw, "attribution") == "medium", $"A: early alert for the {CanaryTest.SaveBytes}-byte save, writer process, medium ({(aw == null ? "none" : S(aw, "event_uid"))})");
        var am = Wd(t.A, "canary_modified");
        bool amOk = am != null && aw != null && S(am, "duplicate_of") == S(aw, "event_uid") && S(am, "dedup_status") == "corroborating" &&
                    S(am, "attribution") == "medium" && am["before"] is Dictionary<string, object?> b1 && L(b1, "size") == CanaryTest.Size &&
                    am["after"] is Dictionary<string, object?> a1 && L(a1, "size") == CanaryTest.SaveBytes;
        Check(true, amOk, $"A: Watchdog canary_modified confirms it (corroborating, duplicate_of the write, size {CanaryTest.Size} -> {CanaryTest.SaveBytes})");

        // B: whole-page write larger than the canary (point B)
        var bEvents = batches.SelectMany(Events).Where(e => S(e, "event_type") == "file_write" && string.Equals(S(e, "file_path"), t.B, StringComparison.OrdinalIgnoreCase)).ToList();
        Check(true, bEvents.Any(e => L(e, "pid") == t.WriterPid && L(e, "bytes") == CanaryTest.PageBytes && e["is_canary"] is true),
            $"B: the {CanaryTest.PageBytes}-byte write is in its batch, marked as canary");
        Check(true, un.All(a => !string.Equals(S(Events(a)[0], "file_path"), t.B, StringComparison.OrdinalIgnoreCase) || S(Events(a)[0], "event_type") != "file_write"),
            "B: no early alert for it (point B)");
        Check(true, Wd(t.B, "canary_modified") != null, "B: the Watchdog still reports canary_modified");

        // C: rename, D: delete
        var cr = Un(t.C, "file_rename");
        Check(true, cr != null && string.Equals(S(cr, "new_file_path"), t.C + CanaryTest.RenameSuffix, StringComparison.OrdinalIgnoreCase),
            $"C: early alert for the rename (new path {(cr == null ? "-" : S(cr, "new_file_path"))})");
        var cw = Wd(t.C, "canary_renamed");
        Check(true, cw != null && string.Equals(S(cw, "new_file_path"), t.C + CanaryTest.RenameSuffix, StringComparison.OrdinalIgnoreCase) && cr != null && S(cw, "duplicate_of") == S(cr, "event_uid"),
            "C: Watchdog canary_renamed confirms it, with the new path");
        var dd = Un(t.D, "file_delete");
        Check(true, dd != null, "D: early alert for the delete");
        var dw = Wd(t.D, "canary_deleted");
        Check(true, dw != null && dd != null && S(dw, "duplicate_of") == S(dd, "event_uid"), "D: Watchdog canary_deleted confirms it");

        // E: ordinary file next to the canaries
        var eEvents = batches.SelectMany(Events).Where(e => string.Equals(S(e, "file_path"), t.E, StringComparison.OrdinalIgnoreCase)).ToList();
        Check(true, eEvents.Count > 0 && eEvents.All(e => e["is_canary"] is false) &&
                    alerts.All(a => !string.Equals(S(Events(a)[0], "file_path"), t.E, StringComparison.OrdinalIgnoreCase)),
            $"E: the ordinary file is not marked and raises no alert ({eEvents.Count} events)");

        var sysPaging = batches.SelectMany(Events).Count(e => e["is_canary"] is true && L(e, "pid") == 4 && S(e, "event_type") == "file_write");
        Check(false, true, $"Cache flush writes by System on canaries: {sysPaging} (kept in host batches, no early alert)");
        var all = batches.SelectMany(Events).ToList();
        int wdCount = all.Count(e => S(e, "source") == "watchdog");
        Check(true, wdCount == 4, $"Watchdog events in batches: {wdCount} (expected 4: A, B, C, D; putting canaries back adds none)");
        var testCanaries = canaries.Where(c => c.Path == t.A || c.Path == t.B || c.Path == t.C || c.Path == t.D).ToList();
        Check(true, testCanaries.Count == 4 && testCanaries.All(c => c.Restores >= 1 && c.Intact && File.Exists(c.Path) &&
                    string.Equals(Watchdog.Hash(c.Path), c.ManifestSha, StringComparison.OrdinalIgnoreCase)),
            $"Canary Manager put A, B, C and D back after {set.RestoreSeconds} s of quiet, same hash as the manifest " +
            $"({string.Join(", ", testCanaries.Select(c => Path.GetFileName(c.Path) + " x" + c.Restores))})");
        Check(true, C("canary-alert-unconfirmed") + C("canary-alert-confirmed") == alerts.Count &&
                    alerts.All(a => S(Events(a)[0], "pid") != agentPid.ToString(CultureInfo.InvariantCulture)),
            "Putting the canaries back raised no alert (the Agent's own file activity is not reported)");
    }

    // ------------------------------------------------------------------- M5 queue, heartbeat and archive checks
    void QueueChecks(StringBuilder sb, List<Dictionary<string, object?>> msgs, List<Dictionary<string, object?>> batches, Action<bool, bool, string> Check)
    {
        static List<Dictionary<string, object?>> Events(Dictionary<string, object?> m) => (List<Dictionary<string, object?>>)m["events"]!;
        sb.AppendLine();
        sb.AppendLine($"Queue: {queue.Path}   {queue.StatsLine()}");
        var r = queue.Range(firstQueueId, lastQueueId);
        sb.AppendLine($"  this run: queue rows {r.Total} (ids {firstQueueId}..{lastQueueId}), sent {r.Sent}, pending {r.Pending}, set aside {r.SetAside}");
        sb.AppendLine($"  sender: sent {sender?.Sent ?? 0}, send failures {sender?.Failures ?? 0}, set aside {sender?.SetAside ?? 0}, receiver {sender?.ReceiverStatus ?? "-"}");

        var ids = msgs.Select(MsgId).ToList();
        Check(true, r.Total == msgs.Count && queue.CountIds(ids) == ids.Distinct().Count() && ids.Distinct().Count() == ids.Count,
            $"Every message of this run is in the queue once ({msgs.Count} messages, {r.Total} queue rows)");
        Check(true, queue.Get("n:etw") == etwNumber && queue.Get("n:sysmon") == sysNumber && queue.Get("n:alert") == alertNumber && queue.Get("n:heartbeat") == hbNumber,
            $"Numbers saved for the next run (etw {etwNumber}, sysmon {sysNumber}, watchdog {wdNumber}, alert {alertNumber}, heartbeat {hbNumber})");
        bool reached = sender?.ReceiverStatus == "ok";
        Check(reached, reached && r.Pending == 0 && r.SetAside == 0,
            reached ? $"All messages of this run were delivered (pending {r.Pending}, set aside {r.SetAside})"
                    : $"Not delivered: receiver {sender?.ReceiverStatus ?? "-"} ({r.Pending} messages wait in the queue for the next run)");

        var hbs = msgs.Where(m => (string)m["message_type"]! == "heartbeat").ToList();
        long hbEvents = hbs.Sum(h => Convert.ToInt64(((Dictionary<string, object?>)h["totals"]!)["events_total"], CultureInfo.InvariantCulture));
        long batchEvents = batches.Sum(m => Events(m).Count);
        Check(true, hbs.Count >= 1 && hbEvents == batchEvents, $"Heartbeats: {hbs.Count}; their period totals add up to the batch events ({hbEvents} = {batchEvents})");
        bool chain = true;
        for (int i = 1; i < hbs.Count; i++)
            if ((string?)((Dictionary<string, object?>)hbs[i]["period"]!)["from"] != (string?)((Dictionary<string, object?>)hbs[i - 1]["period"]!)["to"]) chain = false;
        Check(true, chain, "Each heartbeat period starts where the previous one ended");

        // sysmon_archive: PID 4 renames of canaries into C:\Sysmon\ stay in the batches but raise no alert
        var arch = batches.SelectMany(Events).Where(e => e["is_canary"] is true && IsArchive(e)).ToList();
        foreach (var e in arch) sb.AppendLine($"  archive rename of a canary: {e["event_uid"]} pid {e["pid"]} {e["file_path"]} -> {e["new_file_path"]}");
        Check(true, arch.All(e => e["new_file_path"] is string np && np.StartsWith(@"C:\Sysmon\", StringComparison.OrdinalIgnoreCase)),
            $"Canary archive renames go into C:\\Sysmon\\ ({arch.Count})");
        var alertEvents = msgs.Where(m => (string)m["message_type"]! == "canary_alert").Select(m => Events(m)[0]).ToList();
        Check(true, alertEvents.All(e => !IsArchive(e)), "No canary alert for a Sysmon archive rename");
    }

}

// ======================================================================= helpers
static class Payload
{
    static object? Field(TraceEvent e, string name)
    {
        int i = e.PayloadIndex(name);
        return i < 0 ? null : e.PayloadValue(i);
    }

    public static string? Str(TraceEvent e, string name) => Field(e, name) is string s && s.Length > 0 ? s : null;

    public static ulong U64(TraceEvent e, string name) => Field(e, name) switch
    {
        ulong u => u,
        long l => unchecked((ulong)l),
        uint u => u,
        int i => unchecked((uint)i),
        ushort u => u,
        IntPtr p => unchecked((ulong)p.ToInt64()),
        UIntPtr p => p.ToUInt64(),
        string s => ParseNumber(s),
        _ => 0
    };

    public static long I64(TraceEvent e, string name) => unchecked((long)U64(e, name));

    static ulong ParseNumber(string s)
    {
        s = s.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return ulong.TryParse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var h) ? h : 0;
        return ulong.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var d) ? d : 0;
    }
}

// Kernel file rundown: a short NT Kernel Logger session; when it stops, Windows lists the
// names of open files (FileIo name rundown). The key is the file key used by Kernel-File.
static class FileRundown
{
    public static Dictionary<ulong, string> Collect(DevicePaths dev)
    {
        var names = new Dictionary<ulong, string>();
        try
        {
            using var k = new TraceEventSession(KernelTraceEventParser.KernelSessionName) { StopOnDispose = true };
            k.EnableKernelProvider(KernelTraceEventParser.Keywords.DiskFileIO | KernelTraceEventParser.Keywords.FileIOInit);
            void Take(FileIONameTraceData d) { if (d.FileKey != 0 && !string.IsNullOrEmpty(d.FileName)) lock (names) names[d.FileKey] = d.FileName; }
            k.Source.Kernel.FileIOFileRundown += Take;
            k.Source.Kernel.FileIOName += Take;
            var th = new Thread(() => k.Source.Process()) { IsBackground = true };
            th.Start();
            Thread.Sleep(1500);
            k.Stop();
            th.Join(10000);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"File name rundown failed: {ex.Message}");
        }
        return names;
    }
}

static class NativeQuery
{
    const int ProcessSequenceNumber = 92;
    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr handle, int infoClass, out ulong info, int length, out int returned);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageName(IntPtr handle, int flags, StringBuilder name, ref int size);

    public static string? ImagePath(int pid)
    {
        if (pid <= 4) return null;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try { var sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : null; }
        finally { CloseHandle(h); }
    }

    // 0 when it cannot be read (protected process, exited, or an older Windows).
    public static ulong SequenceNumber(int pid)
    {
        if (pid <= 4) return 0;
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return 0;
        try { return NtQueryInformationProcess(h, ProcessSequenceNumber, out ulong seq, 8, out _) == 0 ? seq : 0; }
        finally { CloseHandle(h); }
    }
}

sealed class DevicePaths
{
    readonly List<(string Device, string Drive)> map = new();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    public DevicePaths()
    {
        foreach (var d in Environment.GetLogicalDrives())
        {
            string drive = d.TrimEnd('\\');
            var sb = new StringBuilder(1024);
            if (QueryDosDevice(drive, sb, sb.Capacity) != 0) map.Add((sb.ToString(), drive));
        }
    }

    public string ToDos(string p)
    {
        foreach (var (dev, drv) in map)
            if (p.StartsWith(dev + "\\", StringComparison.OrdinalIgnoreCase)) return drv + p.Substring(dev.Length);
        return p;
    }
}


// ======================================================================= self-test
sealed class SelfTest
{
    public static readonly int[] Sizes = { 1111, 2222, 3333 };
    public string P1 = "", P2 = "";
    public int WriterPid, ChildPid;
    public ulong WriterSeqFromQuery;

    // The marker work is done by a separate writer process (this program with --writer),
    // because the Agent ignores its own file activity.
    public static SelfTest Run()
    {
        var t = new SelfTest();
        string n = "ravyn-m3-" + Guid.NewGuid().ToString("N").Substring(0, 8);
        t.P1 = Path.Combine(Path.GetTempPath(), n + ".ps1");
        t.P2 = Path.Combine(Path.GetTempPath(), n + "-renamed.ps1");
        var psi = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add("--writer"); psi.ArgumentList.Add(t.P1); psi.ArgumentList.Add(t.P2);
        using var p = System.Diagnostics.Process.Start(psi)!;
        t.WriterPid = p.Id;
        t.WriterSeqFromQuery = NativeQuery.SequenceNumber(p.Id);
        p.WaitForExit();
        Thread.Sleep(500);
        var c = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c exit 0") { UseShellExecute = false, CreateNoWindow = true };
        using var cmd = System.Diagnostics.Process.Start(c)!;
        t.ChildPid = cmd.Id;
        cmd.WaitForExit();
        return t;
    }
}

static class Writer
{
    // 3 writes (1111 + 2222 + 3333 = 6666 bytes), one read of 6666 bytes, rename, delete.
    public static int Run(string p1, string p2)
    {
        Thread.Sleep(1500);   // give the Agent time to see this process start
        // Ordinary application writes: no write-through and no flush to disk, so the cache manager
        // (System, PID 4) writes the data to disk later, as for most programs.
        using (var fs = new FileStream(p1, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.None))
        {
            foreach (int size in SelfTest.Sizes)
            {
                var buf = new byte[size];
                Array.Fill(buf, (byte)'#');
                fs.Write(buf, 0, buf.Length);
                Thread.Sleep(200);
            }
        }
        Thread.Sleep(300);
        using (var fs = new FileStream(p1, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.None))
        {
            var buf = new byte[8192];
            _ = fs.Read(buf, 0, 6666);
        }
        Thread.Sleep(300);
        File.Move(p1, p2);
        Thread.Sleep(300);
        File.Delete(p2);
        Thread.Sleep(500);
        return 0;
    }
}

// M7: load generator for the burst test (--burst). It works only on files it creates itself, in a folder that
// must be empty: it creates N files of random bytes, then for each file reads it, writes new random bytes over it
// (same size) and renames it to .locked. This is the file pattern of ransomware, with no encryption at all.
// --rate 0 = as fast as possible, otherwise files per second in the second phase. Prints key=value lines (UTC).
static class Burst
{
    public static int Run(string[] args)
    {
        string dir = Path.GetFullPath(args[1]);
        int files = 1000, sizeKb = 64;
        double rate = 0;
        for (int i = 2; i + 1 < args.Length; i++)
        {
            if (args[i] == "--files") files = Math.Max(1, int.Parse(args[++i], CultureInfo.InvariantCulture));
            else if (args[i] == "--size-kb") sizeKb = Math.Max(1, int.Parse(args[++i], CultureInfo.InvariantCulture));
            else if (args[i] == "--rate") rate = Math.Max(0, double.Parse(args[++i], CultureInfo.InvariantCulture));
        }
        Directory.CreateDirectory(dir);
        if (Directory.EnumerateFileSystemEntries(dir).Any()) { Console.Error.WriteLine($"Folder is not empty: {dir}"); return 2; }

        var buf = new byte[sizeKb * 1024];
        var rbuf = new byte[buf.Length];
        var paths = Enumerable.Range(1, files).Select(n => Path.Combine(dir, $"burst-{n:D5}.dat")).ToList();
        Thread.Sleep(1500);   // give the Agent time to see this process start

        // phase 1: create the files
        var t0 = DateTime.UtcNow;
        foreach (var p in paths)
        {
            Random.Shared.NextBytes(buf);
            using var fs = new FileStream(p, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.None);
            fs.Write(buf, 0, buf.Length);
        }
        var t1 = DateTime.UtcNow;
        Thread.Sleep(3000);

        // phase 2: read, write over, rename
        var t2 = DateTime.UtcNow;
        var sw = Stopwatch.StartNew();
        for (int k = 0; k < paths.Count; k++)
        {
            if (rate > 0)
            {
                double wait = k / rate - sw.Elapsed.TotalSeconds;
                if (wait > 0) Thread.Sleep(TimeSpan.FromSeconds(wait));
            }
            string p = paths[k];
            using (var fs = new FileStream(p, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None))
            {
                int got = 0;
                while (got < rbuf.Length) { int n = fs.Read(rbuf, got, rbuf.Length - got); if (n == 0) break; got += n; }
                Random.Shared.NextBytes(buf);
                fs.Position = 0;
                fs.Write(buf, 0, buf.Length);
            }
            File.Move(p, p + ".locked");
        }
        var t3 = DateTime.UtcNow;
        Console.WriteLine($"pid={Environment.ProcessId}");
        Console.WriteLine($"folder={dir}");
        Console.WriteLine($"files={files}");
        Console.WriteLine($"size_kb={sizeKb}");
        Console.WriteLine($"rate={rate.ToString(CultureInfo.InvariantCulture)}");
        Console.WriteLine($"create_start={Fmt.Iso(t0)}");
        Console.WriteLine($"create_end={Fmt.Iso(t1)}");
        Console.WriteLine($"change_start={Fmt.Iso(t2)}");
        Console.WriteLine($"change_end={Fmt.Iso(t3)}");
        Console.WriteLine($"change_files_per_second={(files / Math.Max(0.001, (t3 - t2).TotalSeconds)).ToString("F1", CultureInfo.InvariantCulture)}");
        Thread.Sleep(1000);
        return 0;
    }
}

// ======================================================================= M4: canaries and the Watchdog
sealed class Canary
{
    public string Id = "", Path = "", ManifestSha = "";
    public long ManifestSize = -1;
    // current known state (the Watchdog's baseline)
    public long Size;
    public string Sha = "";
    public DateTime LastWrite, LastIntact;
    public bool Gone, Changed, IntactAtStart;
    // Canary Manager
    public string? StorePath;
    public bool StoreOk;                    // a clean copy (hash = manifest) is kept
    public FileAttributes Attributes = FileAttributes.Normal;
    public DateTime? LastActivity;          // last change seen; put back once quiet
    public int Restores;
    // a change being observed
    public DateTime? FirstChange, MissingSince;
    public long SeenSize = -1;
    public DateTime SeenWrite, SeenAt;

    public bool Intact => !Gone && string.Equals(Sha, ManifestSha, StringComparison.OrdinalIgnoreCase);

    public void Baseline()
    {
        LastIntact = DateTime.UtcNow;
        if (!File.Exists(Path)) { Gone = true; Size = ManifestSize; Sha = ManifestSha; return; }
        var fi = new FileInfo(Path);
        Size = fi.Length; LastWrite = fi.LastWriteTimeUtc;
        Sha = Watchdog.Hash(Path) ?? ManifestSha;
        if (ManifestSha.Length == 0) ManifestSha = Sha;
        if (ManifestSize <= 0) ManifestSize = Size;
        IntactAtStart = string.Equals(Sha, ManifestSha, StringComparison.OrdinalIgnoreCase);
        try { Attributes = File.GetAttributes(Path); } catch { }
    }
}

sealed class WatchRaw
{
    public Canary C = null!;
    public string Type = "";            // canary_modified | canary_renamed | canary_deleted
    public string? NewPath;
    public DateTime LastIntact, Detected;
    public long BeforeSize, AfterSize;
    public string? BeforeSha, AfterSha;
}

// Reads the canary manifest. Field names are matched loosely (case and underscores ignored) so the
// manifest written by Ravyn-CanarySetup.ps1 and the self-test manifest are both read.
static class CanaryManifest
{
    public const string DefaultPath = @"C:\ProgramData\Ravyn\canary\manifest.json";

    public static List<Canary> Load(string path)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var list = new List<Canary>();
        foreach (var it in Items(doc.RootElement))
        {
            if (it.ValueKind != JsonValueKind.Object) continue;
            string? Get(params string[] names)
            {
                foreach (var p in it.EnumerateObject())
                {
                    string k = p.Name.Replace("_", "").ToLowerInvariant();
                    if (!names.Contains(k)) continue;
                    return p.Value.ValueKind switch
                    {
                        JsonValueKind.String => p.Value.GetString(),
                        JsonValueKind.Number => p.Value.GetRawText(),
                        _ => null
                    };
                }
                return null;
            }
            string? path0 = Get("path", "canarypath", "fullname", "fullpath", "filepath");
            if (string.IsNullOrWhiteSpace(path0)) continue;
            list.Add(new Canary
            {
                Id = Get("canaryid", "id", "guid") ?? Guid.NewGuid().ToString(),
                Path = System.IO.Path.GetFullPath(path0),
                ManifestSha = (Get("sha256", "hash", "sha256hash", "filehash") ?? "").ToUpperInvariant(),
                ManifestSize = long.TryParse(Get("size", "sizebytes", "length", "filesize"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : -1
            });
        }
        if (list.Count == 0) throw new InvalidDataException("no canary entries with a path");
        return list;
    }

    static List<JsonElement> Items(JsonElement r)
    {
        if (r.ValueKind == JsonValueKind.Array) return r.EnumerateArray().ToList();
        if (r.ValueKind != JsonValueKind.Object) return new();
        foreach (var p in r.EnumerateObject())
            if (p.Value.ValueKind == JsonValueKind.Array && p.Value.EnumerateArray().Any(x => x.ValueKind == JsonValueKind.Object))
                return p.Value.EnumerateArray().ToList();
        var objs = r.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Object).Select(p => p.Value).ToList();
        return objs.Count > 0 ? objs : new List<JsonElement> { r };
    }
}

// Built-in Watchdog (same logic as Ravyn-Watchdog.ps1): a file-system watcher wakes the check at once,
// and the check also runs every second. A change in size or last-write time is hashed once the file has
// been stable for 300 ms; a missing canary is a rename (seen by the watcher) or a delete.
sealed class Watchdog
{
    static readonly TimeSpan Stable = TimeSpan.FromMilliseconds(300);
    readonly List<Canary> list;
    readonly ConcurrentQueue<WatchRaw> output;
    readonly AutoResetEvent wake = new(false);
    readonly ConcurrentDictionary<string, string> renamed = new(StringComparer.OrdinalIgnoreCase);
    readonly List<FileSystemWatcher> fsw = new();
    volatile bool stopping;
    Thread? th;
    public int Errors;

    readonly TimeSpan? restoreAfter;
    public readonly ConcurrentQueue<string> Notes = new();   // restore results, logged by the Agent

    public Watchdog(List<Canary> canaries, ConcurrentQueue<WatchRaw> output, TimeSpan? restoreAfter = null)
    {
        list = canaries; this.output = output; this.restoreAfter = restoreAfter;
        // a canary already changed or missing at start, with a clean copy, is put back after the quiet time
        foreach (var c in list) if (!c.Intact && c.StoreOk) c.LastActivity = DateTime.UtcNow;
    }

    public void Start()
    {
        foreach (var dir in list.Select(c => Path.GetDirectoryName(c.Path)!).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var w = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 65536
                };
                w.Changed += (_, _) => wake.Set();
                w.Created += (_, _) => wake.Set();
                w.Deleted += (_, _) => wake.Set();
                w.Renamed += (_, a) => { renamed[a.OldFullPath] = a.FullPath; wake.Set(); };
                w.Error += (_, _) => { Interlocked.Increment(ref Errors); wake.Set(); };
                w.EnableRaisingEvents = true;
                fsw.Add(w);
            }
            catch (Exception) { Interlocked.Increment(ref Errors); }
        }
        th = new Thread(Loop) { IsBackground = true, Name = "watchdog" };
        th.Start();
    }

    public void Stop()
    {
        stopping = true;
        wake.Set();
        th?.Join(5000);
        foreach (var w in fsw) w.Dispose();
    }

    void Loop()
    {
        while (!stopping)
        {
            bool busy = list.Any(c => !c.Gone && (c.FirstChange != null || c.MissingSince != null));
            wake.WaitOne(busy ? 100 : 1000);
            foreach (var c in list) Check(c, DateTime.UtcNow, false);
            foreach (var c in list) Restore(c, DateTime.UtcNow);
        }
        Thread.Sleep(Stable);
        foreach (var c in list) Check(c, DateTime.UtcNow, true);
    }

    void Check(Canary c, DateTime now, bool force)
    {
        if (c.Gone) return;
        try
        {
            if (!File.Exists(c.Path))
            {
                if (c.MissingSince == null) { c.MissingSince = now; c.FirstChange ??= now; if (!force) return; }
                if (!force && now - c.MissingSince.Value < TimeSpan.FromMilliseconds(200)) return;   // wait for the watcher's rename notice
                bool ren = renamed.TryRemove(c.Path, out var np);
                // a rename: size and hash of the file at its new path (null if it cannot be read, e.g. moved again)
                string? afterSha = null; long afterSize = -1;
                if (ren && np != null)
                {
                    afterSha = Hash(np);
                    try { if (afterSha != null) afterSize = new FileInfo(np).Length; } catch (Exception) { afterSha = null; }
                }
                Emit(c, ren ? "canary_renamed" : "canary_deleted", ren ? np : null, afterSha, afterSize);
                c.Gone = true; c.Changed = true; c.MissingSince = null; c.FirstChange = null;
                return;
            }
            c.MissingSince = null;
            var fi = new FileInfo(c.Path);
            long len = fi.Length;
            DateTime lw = fi.LastWriteTimeUtc;
            if (len == c.Size && lw == c.LastWrite && c.FirstChange == null) { c.LastIntact = now; return; }
            c.FirstChange ??= now;
            if (c.SeenSize != len || c.SeenWrite != lw) { c.SeenSize = len; c.SeenWrite = lw; c.SeenAt = now; if (!force) return; }
            if (!force && now - c.SeenAt < Stable) return;
            string? sha = Hash(c.Path);
            if (sha == null) return;   // still open by the writer: next round
            if (string.Equals(sha, c.Sha, StringComparison.OrdinalIgnoreCase))
            {
                c.Size = len; c.LastWrite = lw; c.FirstChange = null; c.SeenSize = -1; c.LastIntact = now;   // touched, content unchanged
                return;
            }
            Emit(c, "canary_modified", null, sha, len);
            c.Size = len; c.Sha = sha; c.LastWrite = lw; c.FirstChange = null; c.SeenSize = -1; c.Changed = true; c.LastIntact = now;
        }
        catch (Exception) { Interlocked.Increment(ref Errors); }
    }

    // Canary Manager: put the clean copy back once nothing has touched the canary for restoreAfter.
    // The Agent's own file activity is not reported, and the new state becomes the Watchdog's baseline,
    // so a restore raises no alert and no Watchdog event.
    void Restore(Canary c, DateTime now)
    {
        if (restoreAfter == null || c.LastActivity == null || now - c.LastActivity.Value < restoreAfter.Value) return;
        if (c.FirstChange != null || c.MissingSince != null) return;          // still changing
        c.LastActivity = null;
        if (c.Intact) return;
        if (!c.StoreOk || c.StorePath == null) { Notes.Enqueue($"Canary {c.Path} changed; no clean copy, not put back"); return; }
        try
        {
            if (File.Exists(c.Path)) File.SetAttributes(c.Path, FileAttributes.Normal);
            string tmp = c.Path + ".ravyn-restore.tmp";
            File.Copy(c.StorePath, tmp, true);
            File.Move(tmp, c.Path, true);
            File.SetAttributes(c.Path, c.Attributes);
            var fi = new FileInfo(c.Path);
            c.Size = fi.Length; c.LastWrite = fi.LastWriteTimeUtc; c.Sha = c.ManifestSha;
            c.Gone = false; c.SeenSize = -1; c.LastIntact = now; c.Restores++; c.FirstChange = null; c.MissingSince = null;
            Notes.Enqueue($"Canary put back: {c.Path} (restore {c.Restores})");
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref Errors);
            c.LastActivity = now;   // try again after the next quiet time
            Notes.Enqueue($"Canary {c.Path} could not be put back: {ex.Message}");
        }
    }

    void Emit(Canary c, string type, string? newPath, string? afterSha, long afterSize)
    {
        c.LastActivity = DateTime.UtcNow;
        output.Enqueue(new WatchRaw
        {
            C = c, Type = type, NewPath = newPath, LastIntact = c.LastIntact, Detected = c.FirstChange ?? DateTime.UtcNow,
            BeforeSize = c.Size, BeforeSha = c.Sha, AfterSize = afterSize, AfterSha = afterSha
        });
    }

    public static string? Hash(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs));
        }
        catch (Exception) { return null; }
    }
}

// Self-test canaries: four test decoys and a manifest of their own (the real canaries are not touched).
sealed class CanaryTest
{
    public const int Size = 990, SaveBytes = 995, PageBytes = 8192;
    public const string RenameSuffix = ".locked";
    public string Dir = "", ManifestPath = "", A = "", B = "", C = "", D = "", E = "";
    public int WriterPid;

    static void Names(CanaryTest t)
    {
        t.A = Path.Combine(t.Dir, "!RAVYN-test-A.docx");
        t.B = Path.Combine(t.Dir, "!RAVYN-test-B.docx");
        t.C = Path.Combine(t.Dir, "!RAVYN-test-C.docx");
        t.D = Path.Combine(t.Dir, "!RAVYN-test-D.docx");
        t.E = Path.Combine(t.Dir, "notes.txt");
    }

    public static CanaryTest Prepare()
    {
        var t = new CanaryTest { Dir = Path.Combine(@"C:\Ravyn\test-canary", DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)) };
        Directory.CreateDirectory(t.Dir);
        Names(t);
        var entries = new List<object>();
        foreach (var p in new[] { t.A, t.B, t.C, t.D })
        {
            string id = Guid.NewGuid().ToString();
            var bytes = Encoding.ASCII.GetBytes($"RAVYN TEST DECOY - not real data. canary_id={id} ".PadRight(Size, '.'));
            File.WriteAllBytes(p, bytes);
            entries.Add(new Dictionary<string, object?>
            {
                ["canary_id"] = id, ["path"] = p,
                ["sha256"] = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)), ["size"] = bytes.Length
            });
        }
        File.WriteAllText(t.E, "ordinary file\r\n");
        t.ManifestPath = Path.Combine(t.Dir, "manifest.json");
        File.WriteAllText(t.ManifestPath, JsonSerializer.Serialize(new Dictionary<string, object?> { ["canaries"] = entries }, new JsonSerializerOptions { WriteIndented = true }));
        return t;
    }

    public void Run()
    {
        var psi = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        psi.ArgumentList.Add("--canary-writer"); psi.ArgumentList.Add(Dir);
        using var p = System.Diagnostics.Process.Start(psi)!;
        WriterPid = p.Id;
        p.WaitForExit();
        Thread.Sleep(3000);   // let the Watchdog findings and their alerts go out
    }

    // A: Notepad-like save (truncate, one 995-byte write). B: one 8192-byte write (point B).
    // E: ordinary file. C: rename. D: delete.
    public static int Writer(string dir)
    {
        var t = new CanaryTest { Dir = dir };
        Names(t);
        Thread.Sleep(1500);
        using (var fs = new FileStream(t.A, FileMode.Create, FileAccess.Write, FileShare.None, 1, FileOptions.None))
        { var buf = new byte[SaveBytes]; Array.Fill(buf, (byte)'N'); fs.Write(buf, 0, buf.Length); }
        Thread.Sleep(1500);
        using (var fs = new FileStream(t.B, FileMode.Open, FileAccess.Write, FileShare.None, 1, FileOptions.WriteThrough))
        { var buf = new byte[PageBytes]; Array.Fill(buf, (byte)'X'); fs.Write(buf, 0, buf.Length); }
        Thread.Sleep(1500);
        File.AppendAllText(t.E, "more text\r\n");
        Thread.Sleep(800);
        File.Move(t.C, t.C + RenameSuffix);
        Thread.Sleep(1500);
        File.Delete(t.D);
        Thread.Sleep(1500);
        return 0;
    }
}

// ======================================================================= M5: durable queue (SQLite)
// outbox: one row per message, written before it can be sent. status 0 = pending, 1 = sent,
// 2 = set aside (the receiver rejected it 3 times; kept, never deleted by the Agent).
// state: the numbers behind event_uid / alert_id / heartbeat_id, each stream's last seq, and counters.
sealed class OutboxQueue : IDisposable
{
    static readonly string[] BatchKinds = { "process_batch", "host_batch", "process_end" };
    public readonly string Path;
    readonly long maxBytes;
    readonly SqliteConnection db;

    public OutboxQueue(string path, long maxBytes)
    {
        Path = System.IO.Path.GetFullPath(path);
        this.maxBytes = maxBytes;
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
        db = Open(Path);
        Exec(db, @"CREATE TABLE IF NOT EXISTS outbox(
                       id INTEGER PRIMARY KEY AUTOINCREMENT, msg_id TEXT NOT NULL, kind TEXT NOT NULL, created_at TEXT NOT NULL,
                       size INTEGER NOT NULL, status INTEGER NOT NULL DEFAULT 0, tries INTEGER NOT NULL DEFAULT 0,
                       last_error TEXT, sent_at TEXT, body TEXT NOT NULL);
                   CREATE INDEX IF NOT EXISTS outbox_status ON outbox(status, id);
                   CREATE INDEX IF NOT EXISTS outbox_msg ON outbox(msg_id);
                   CREATE INDEX IF NOT EXISTS outbox_kind ON outbox(status, kind, id);
                   CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v INTEGER NOT NULL, updated_at TEXT NOT NULL);");
        // The file gives freed pages back to the disk (incremental vacuum). An older queue file is converted once.
        if (Scalar("PRAGMA auto_vacuum") != 2) Exec(db, "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;");
        Housekeep();
    }

    // Sent rows are kept 1 hour (for delivery checks), seq of streams not seen for 7 days is forgotten,
    // then freed pages and the WAL file are given back to the disk. Called at start and every heartbeat.
    // M7: done in small steps, so no step keeps the database locked for long. On 2026-12-17 one big delete,
    // a full vacuum and a TRUNCATE checkpoint of an 840 MB queue held the lock for minutes: the sender failed
    // with "database is locked" and the pipeline stopped. Now: old sent rows are deleted 500 at a time for at
    // most 2 s (the rest next heartbeat), at most 2048 free pages (8 MB) are given back, and the WAL is
    // checkpointed without waiting for readers (journal_size_limit keeps the WAL file small).
    public void Housekeep()
    {
        string t1 = Fmt.Iso(DateTime.UtcNow.AddHours(-1));
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < 2000)
        {
            using var c = db.CreateCommand();
            c.CommandText = "DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE status = 1 AND sent_at < $t1 ORDER BY id LIMIT 500)";
            c.Parameters.AddWithValue("$t1", t1);
            if (c.ExecuteNonQuery() == 0) break;
        }
        using (var c = db.CreateCommand())
        {
            c.CommandText = "DELETE FROM state WHERE k LIKE 'seq:%' AND updated_at < $t7;";
            c.Parameters.AddWithValue("$t7", Fmt.Iso(DateTime.UtcNow.AddDays(-7)));
            c.ExecuteNonQuery();
        }
        Exec(db, "PRAGMA incremental_vacuum(2048);");
        using (var c = db.CreateCommand()) { c.CommandText = "PRAGMA wal_checkpoint(PASSIVE);"; using var rd = c.ExecuteReader(); while (rd.Read()) { } }
    }

    public static SqliteConnection Open(string path)
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
        c.Open();
        Exec(c, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=10000; PRAGMA journal_size_limit=67108864;");
        return c;
    }

    public static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    public long Get(string k)
    {
        using var c = db.CreateCommand();
        c.CommandText = "SELECT v FROM state WHERE k = $k";
        c.Parameters.AddWithValue("$k", k);
        return c.ExecuteScalar() is long v ? v : 0;
    }

    // One transaction: the messages and the numbers they used. Returns the first and last row id.
    public (long First, long Last) Append(List<(string Id, string Kind, string Body)> rows, Dictionary<string, long> state)
    {
        long first = 0, last = 0;
        string now = Fmt.Iso(DateTime.UtcNow);
        using var tx = db.BeginTransaction();
        using (var ins = db.CreateCommand())
        {
            ins.Transaction = tx;
            ins.CommandText = "INSERT INTO outbox(msg_id, kind, created_at, size, body) VALUES($id, $kind, $t, $size, $body); SELECT last_insert_rowid();";
            var pId = ins.Parameters.Add("$id", SqliteType.Text);
            var pKind = ins.Parameters.Add("$kind", SqliteType.Text);
            var pT = ins.Parameters.Add("$t", SqliteType.Text);
            var pSize = ins.Parameters.Add("$size", SqliteType.Integer);
            var pBody = ins.Parameters.Add("$body", SqliteType.Text);
            foreach (var r in rows)
            {
                pId.Value = r.Id; pKind.Value = r.Kind; pT.Value = now; pSize.Value = (long)Encoding.UTF8.GetByteCount(r.Body); pBody.Value = r.Body;
                last = (long)ins.ExecuteScalar()!;
                if (first == 0) first = last;
            }
        }
        using (var up = db.CreateCommand())
        {
            up.Transaction = tx;
            up.CommandText = "INSERT INTO state(k, v, updated_at) VALUES($k, $v, $t) ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at;";
            var pk = up.Parameters.Add("$k", SqliteType.Text);
            var pv = up.Parameters.Add("$v", SqliteType.Integer);
            up.Parameters.AddWithValue("$t", now);
            foreach (var kv in state) { pk.Value = kv.Key; pv.Value = kv.Value; up.ExecuteNonQuery(); }
        }
        tx.Commit();
        return (first, last);
    }

    // Size limit: past it, the oldest pending batches are removed until the queue is at 90% of the limit.
    // Alerts and heartbeats are never removed. The count goes to state "dropped_batches" (heartbeat).
    public void EnforceLimit()
    {
        long total = Scalar("SELECT COALESCE(SUM(size), 0) FROM outbox WHERE status IN (0, 2)");
        if (total <= maxBytes) return;
        long target = maxBytes * 9 / 10, removed = 0, n = 0;
        var ids = new List<long>();
        using (var c = db.CreateCommand())
        {
            c.CommandText = "SELECT id, size FROM outbox WHERE status = 0 AND kind IN ('process_batch', 'host_batch', 'process_end') ORDER BY id";
            using var rd = c.ExecuteReader();
            while (rd.Read() && total - removed > target) { ids.Add(rd.GetInt64(0)); removed += rd.GetInt64(1); }
        }
        using var tx = db.BeginTransaction();
        using (var del = db.CreateCommand())
        {
            del.Transaction = tx;
            del.CommandText = "DELETE FROM outbox WHERE id = $id AND status = 0";
            var p = del.Parameters.Add("$id", SqliteType.Integer);
            foreach (var id in ids) { p.Value = id; n += del.ExecuteNonQuery(); }
        }
        using (var up = db.CreateCommand())
        {
            up.Transaction = tx;
            up.CommandText = "INSERT INTO state(k, v, updated_at) VALUES('dropped_batches', $n, $t) ON CONFLICT(k) DO UPDATE SET v = v + $n, updated_at = $t;";
            up.Parameters.AddWithValue("$n", n);
            up.Parameters.AddWithValue("$t", Fmt.Iso(DateTime.UtcNow));
            up.ExecuteNonQuery();
        }
        tx.Commit();
        Console.WriteLine($"Queue over {maxBytes / 1048576} MB: dropped the {n} oldest pending batches");
    }

    long Scalar(string sql)
    {
        using var c = db.CreateCommand();
        c.CommandText = sql;
        return c.ExecuteScalar() is long v ? v : 0;
    }

    public (long Pending, string? OldestPending, long DiskBytes, long SetAside, long Dropped) Stats()
    {
        long pending = Scalar("SELECT COUNT(*) FROM outbox WHERE status = 0");
        long aside = Scalar("SELECT COUNT(*) FROM outbox WHERE status = 2");
        string? oldest;
        using (var c = db.CreateCommand()) { c.CommandText = "SELECT MIN(created_at) FROM outbox WHERE status = 0"; oldest = c.ExecuteScalar() as string; }
        long disk = 0;
        foreach (var f in new[] { Path, Path + "-wal", Path + "-shm" }) if (File.Exists(f)) disk += new FileInfo(f).Length;
        return (pending, oldest, disk, aside, Get("dropped_batches"));
    }

    public string StatsLine()
    {
        var s = Stats();
        return $"pending {s.Pending}, set aside {s.SetAside}, dropped batches {s.Dropped}, {s.DiskBytes / 1024} KB on disk";
    }

    public (long Total, long Pending, long Sent, long SetAside) Range(long first, long last)
    {
        if (first <= 0) return (0, 0, 0, 0);
        using var c = db.CreateCommand();
        c.CommandText = "SELECT COUNT(*), COALESCE(SUM(status = 0), 0), COALESCE(SUM(status = 1), 0), COALESCE(SUM(status = 2), 0) FROM outbox WHERE id BETWEEN $a AND $b";
        c.Parameters.AddWithValue("$a", first);
        c.Parameters.AddWithValue("$b", last);
        using var rd = c.ExecuteReader();
        rd.Read();
        return (rd.GetInt64(0), rd.GetInt64(1), rd.GetInt64(2), rd.GetInt64(3));
    }

    public long CountIds(IEnumerable<string> ids)
    {
        using var c = db.CreateCommand();
        c.CommandText = "SELECT COUNT(*) FROM outbox WHERE msg_id = $id";
        var p = c.Parameters.Add("$id", SqliteType.Text);
        long found = 0;
        foreach (var id in ids.Distinct()) { p.Value = id; if (c.ExecuteScalar() is long n && n > 0) found++; }
        return found;
    }

    // --export-queue: one JSON line per row, the stored body unchanged (for Check-RavynDelivery.ps1).
    public static int Export(string dbPath, string outFile)
    {
        if (!File.Exists(dbPath)) { Console.Error.WriteLine($"No queue at {dbPath}"); return 2; }
        using var c = Open(dbPath);
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT id, msg_id, kind, status, tries, created_at, sent_at, body FROM outbox ORDER BY id";
        using var rd = cmd.ExecuteReader();
        using var w = new StreamWriter(outFile, false, new UTF8Encoding(false));
        string[] st = { "pending", "sent", "set_aside" };
        int n = 0;
        while (rd.Read())
        {
            w.Write("{\"id\":" + rd.GetInt64(0).ToString(CultureInfo.InvariantCulture));
            w.Write(",\"msg_id\":" + JsonSerializer.Serialize(rd.GetString(1)));
            w.Write(",\"kind\":" + JsonSerializer.Serialize(rd.GetString(2)));
            w.Write(",\"status\":\"" + st[Math.Clamp((int)rd.GetInt64(3), 0, 2)] + "\"");
            w.Write(",\"tries\":" + rd.GetInt64(4).ToString(CultureInfo.InvariantCulture));
            w.Write(",\"created_at\":" + JsonSerializer.Serialize(rd.GetString(5)));
            w.Write(",\"sent_at\":" + (rd.IsDBNull(6) ? "null" : JsonSerializer.Serialize(rd.GetString(6))));
            w.Write(",\"body\":" + rd.GetString(7) + "}\n");
            n++;
        }
        Console.WriteLine($"Exported {n} queue rows to {outFile}");
        return 0;
    }

    public void Dispose() => db.Dispose();
}

// ======================================================================= M5: sender
// Sends the oldest pending message, one at a time, so the receiver gets them in queue order.
// 2026-12-18 (user decision, Pair 4 agreed the backend needs no overall order): a pending canary_alert is sent
// before any other pending message, so under load an alert does not wait behind batches. Batches, heartbeats and
// alerts each keep their own order (oldest first).
// Replies (2026-12-27, user decision on Pair 4's proposal):
//   2xx = delivered (Pair 4's ack body {"ack", "status": "stored" | "duplicate"} is not needed for this).
//   400, 422, 413 = the message itself is rejected: set aside at once (kept in the queue, never deleted; counted in the
//   heartbeat) and the sender goes on. Before: set aside after 3 rejections.
//   401, 403 = bad or missing token: the message stays pending; retried every 60 s (+-20%) until the token works.
//   Any other reply, no answer, 5xx, 408, 429 = wait and retry the same message: 1 s, doubling up to 60 s, +-20%.
//   (Other 4xx such as 404 are a setting or server problem, not the message's, so they are retried too: assumption.)
// 2027-01-02: Sysmon archive cleanup (limits agreed with Pair 3). Runs 2 min after start, then every 10 min, on a
// thread-pool thread. Rules, in order: (1) a file that entered the archive more than archive_max_days ago goes;
// (2) while the archive is over archive_max_gb, the oldest go; (3) while free space on its drive is under
// archive_min_free_gb, the oldest go until it is reached or the archive is empty. The free-space rule wins.
// "Entered the archive": Sysmon keeps the deleted file's own modified time, so that time is not used. It is the
// earlier of the file's created time (set when Sysmon archives it) and the time the Agent first saw it (archive-seen.tsv). Every file is listed in archive-cleanup.log (UTC, tab-separated,
// with its SHA-256 when removed). A real run removes at most 2 GB, so a big first cleanup is spread over many runs.
// Files created less than 60 s ago are never touched (Sysmon may still be writing them).
sealed class ArchiveCleanup
{
    const long PerRunBytes = 2L << 30;
    readonly Settings set;
    readonly Action<string> log;
    readonly string seenFile = Path.Combine(Settings.AgentDir, "archive-seen.tsv");
    readonly string logFile = Path.Combine(Settings.AgentDir, "archive-cleanup.log");
    readonly CancellationTokenSource cts = new();
    Timer? timer;
    int running;

    public ArchiveCleanup(Settings s, Action<string> l) { set = s; log = l; }

    public void Start()
    {
        log($"Sysmon archive cleanup: {set.ArchiveCleanup} | {set.ArchiveDir} | older than {set.ArchiveMaxDays} days, archive over {set.ArchiveMaxGb} GB, free space under {set.ArchiveMinFreeGb} GB | log {logFile}");
        timer = new Timer(_ => Pass(), null, TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(10));
    }

    public void Stop()
    {
        cts.Cancel();
        timer?.Dispose();
        for (int i = 0; i < 50 && Volatile.Read(ref running) == 1; i++) Thread.Sleep(100);
    }

    // Size and times are read once, at listing: after a delete FileInfo would read the disk again and throw.
    sealed record Item(FileInfo F, DateTime Entered, long Bytes, DateTime Created, DateTime Modified);

    void Pass()
    {
        if (Interlocked.Exchange(ref running, 1) == 1) return;
        try { Run(); }
        catch (Exception ex) { log($"Sysmon archive cleanup failed: {ex.GetType().Name}: {ex.Message}"); }
        finally { Volatile.Write(ref running, 0); }
    }

    void Run()
    {
        bool dry = set.ArchiveCleanup != "on";
        var now = DateTime.UtcNow;
        var dir = new DirectoryInfo(set.ArchiveDir);
        if (!dir.Exists) { log($"Sysmon archive cleanup: {set.ArchiveDir} not found"); return; }

        var seen = LoadSeen();
        var files = dir.GetFiles("*", SearchOption.TopDirectoryOnly);
        var nowSeen = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in files) nowSeen[f.Name] = seen.TryGetValue(f.Name, out var t) ? t : now;
        SaveSeen(nowSeen);

        // 2027-01-02 (user decision): Sysmon sets a file's created time when it puts it in the archive (seen on the VM:
        // created 2026-12-18, modified 2026-12-04), so the earlier of that and the first time the Agent saw it counts.
        var items = files.Select(f => new Item(f, f.CreationTimeUtc < nowSeen[f.Name] ? f.CreationTimeUtc : nowSeen[f.Name], f.Length, f.CreationTimeUtc, f.LastWriteTimeUtc))
                         .OrderBy(i => i.Entered).ThenBy(i => i.Created).ThenBy(i => i.F.Name, StringComparer.OrdinalIgnoreCase)
                         .ToList();
        long total = items.Sum(i => i.Bytes);
        long free = new DriveInfo(Path.GetPathRoot(dir.FullName)!).AvailableFreeSpace;
        long maxBytes = (long)set.ArchiveMaxGb << 30, minFree = (long)set.ArchiveMinFreeGb << 30;
        var cutoff = now.AddDays(-set.ArchiveMaxDays);

        // Plan: which files go and why, in the order above, as if each removal freed its size.
        var plan = new List<(Item I, string Reason)>();
        long left = total, freeAfter = free;
        foreach (var i in items)
        {
            if (i.Created > now.AddSeconds(-60)) continue;
            string? why = i.Entered < cutoff ? "age" : left > maxBytes ? "size" : freeAfter < minFree ? "free_space" : null;
            if (why == null) continue;
            plan.Add((i, why));
            left -= i.Bytes; freeAfter += i.Bytes;
        }

        long done = 0; int removed = 0, failed = 0;
        using (var w = OpenLog())
        {
            foreach (var (i, why) in plan)
            {
                if (cts.IsCancellationRequested) break;
                if (!dry && done >= PerRunBytes) break;
                string sha = "", result = dry ? "would_remove" : "removed";
                if (!dry)
                {
                    try
                    {
                        using (var fs = new FileStream(i.F.FullName, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 1 << 20))
                            sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs));
                        Remove(i.F);
                        removed++; done += i.Bytes;
                    }
                    catch (FileNotFoundException) { result = "already_gone"; sha = ""; }
                    catch (Exception ex) { result = "failed: " + ex.Message.Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' '); sha = ""; failed++; }
                }
                else done += i.Bytes;
                w.WriteLine(string.Join('\t', Fmt.Iso(DateTime.UtcNow), result, why, i.F.Name, i.Bytes.ToString(CultureInfo.InvariantCulture),
                    Fmt.Iso(i.Entered), Fmt.Iso(i.Created), Fmt.Iso(i.Modified), sha));
                w.Flush();   // each line on disk at once, so a removed file is never left out of the log
            }
            w.WriteLine(string.Join('\t', Fmt.Iso(DateTime.UtcNow), dry ? "dry_run_pass" : "pass",
                $"files {items.Count}", $"archive {total / 1048576.0:F0} MB", $"free {free / 1073741824.0:F1} GB",
                $"planned {plan.Count} ({plan.Sum(p => p.I.Bytes) / 1048576.0:F0} MB)", dry ? "" : $"removed {removed} ({done / 1048576.0:F0} MB), failed {failed}"));
        }
        string N(string r) => $"{plan.Count(p => p.Reason == r)}";
        log(dry
            ? $"Sysmon archive cleanup (dry run): {items.Count} files, {total / 1073741824.0:F2} GB, free {free / 1073741824.0:F1} GB; would remove {plan.Count} files, {plan.Sum(p => p.I.Bytes) / 1073741824.0:F2} GB (age {N("age")}, size {N("size")}, free space {N("free_space")}); nothing removed"
            : $"Sysmon archive cleanup: {items.Count} files, {total / 1073741824.0:F2} GB, free {free / 1073741824.0:F1} GB; removed {removed} files, {done / 1073741824.0:F2} GB, failed {failed}; {plan.Count - removed - failed} left for the next runs");
    }

    // 2027-01-02: some archived files keep the ACL of the Windows file they copy (TrustedInstaller full, SYSTEM read only),
    // so a plain delete by SYSTEM is refused. Then the file is opened for delete with backup semantics, which the
    // restore privilege allows whatever the file's ACL says (LocalSystem holds it; it is turned on once, here).
    static int restoreOn;
    void Remove(FileInfo f)
    {
        if ((f.Attributes & FileAttributes.ReadOnly) != 0) try { f.Attributes &= ~FileAttributes.ReadOnly; } catch (UnauthorizedAccessException) { }
        try { File.Delete(f.FullName); return; }
        catch (UnauthorizedAccessException) { }
        if (Interlocked.CompareExchange(ref restoreOn, 1, 0) == 0)
            log(Native.EnablePrivilege("SeRestorePrivilege") ? "Sysmon archive cleanup: restore privilege on (for files whose ACL refuses SYSTEM)" : $"Sysmon archive cleanup: restore privilege not turned on (error {Marshal.GetLastWin32Error()})");
        using (var h = Native.CreateFileW(f.FullName, 0x00010000 /* DELETE */, 7 /* share read, write, delete */, IntPtr.Zero, 3 /* OPEN_EXISTING */,
                   0x02000000 | 0x04000000 /* BACKUP_SEMANTICS | DELETE_ON_CLOSE */, IntPtr.Zero))
        {
            if (h.IsInvalid) throw new UnauthorizedAccessException($"delete refused (error {Marshal.GetLastWin32Error()})");
        }
        if (File.Exists(f.FullName)) throw new IOException("still there after delete");
    }

    static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivilege state, int len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [StructLayout(LayoutKind.Sequential, Pack = 4)] struct TokenPrivilege { public int Count; public long Luid; public int Attributes; }

        public static bool EnablePrivilege(string name)
        {
            if (!OpenProcessToken(Process.GetCurrentProcess().Handle, 0x0020 | 0x0008 /* ADJUST | QUERY */, out var tok)) return false;
            try
            {
                if (!LookupPrivilegeValueW(null, name, out var luid)) return false;
                var tp = new TokenPrivilege { Count = 1, Luid = luid, Attributes = 2 /* ENABLED */ };
                return AdjustTokenPrivileges(tok, false, ref tp, Marshal.SizeOf<TokenPrivilege>(), IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0;
            }
            finally { CloseHandle(tok); }
        }
    }

    StreamWriter OpenLog()
    {
        Directory.CreateDirectory(Settings.AgentDir);
        if (File.Exists(logFile) && new FileInfo(logFile).Length > 50L * 1024 * 1024) File.Move(logFile, logFile + ".1", true);
        bool isNew = !File.Exists(logFile);
        var w = new StreamWriter(logFile, true, new UTF8Encoding(false));
        if (isNew) w.WriteLine("utc\tresult\treason\tfile\tbytes\tentered_archive\tcreated\tmodified\tsha256");
        return w;
    }

    Dictionary<string, DateTime> LoadSeen()
    {
        var d = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(seenFile)) return d;
        foreach (var line in File.ReadLines(seenFile))
        {
            int t = line.IndexOf('\t');
            if (t > 0 && long.TryParse(line.AsSpan(t + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var ticks))
                d[line[..t]] = new DateTime(ticks, DateTimeKind.Utc);
        }
        return d;
    }

    void SaveSeen(Dictionary<string, DateTime> d)
    {
        string tmp = seenFile + ".tmp";
        File.WriteAllLines(tmp, d.Select(kv => kv.Key + "\t" + kv.Value.Ticks.ToString(CultureInfo.InvariantCulture)));
        File.Move(tmp, seenFile, true);
    }
}

sealed class Sender
{
    readonly string dbPath, url;
    readonly string? token;
    readonly Action<string> log;
    string? lastProblem;
    Thread? th;
    volatile bool stopNow;
    DateTime drainUntil = DateTime.MaxValue;
    long sent, failures, setAside, dbErrors;
    public long Sent => Interlocked.Read(ref sent);
    public long DbErrors => Interlocked.Read(ref dbErrors);   // M7: queue database locked (waited out, not fatal)
    public long Failures => Interlocked.Read(ref failures);
    public long SetAside => Interlocked.Read(ref setAside);
    public volatile string ReceiverStatus = "not tried";

    public Sender(string dbPath, string url, string? token = null, Action<string>? log = null)
    { this.dbPath = dbPath; this.url = url; this.token = token; this.log = log ?? (m => Console.WriteLine(m)); }

    // agent.log gets one line when a kind of problem starts and one when sending works again, not one per retry.
    void Problem(string? kind, string text)
    {
        if (kind == lastProblem) return;
        if (kind != null) log(text); else if (lastProblem != null) log("Sender: the receiver accepts messages again");
        lastProblem = kind;
    }

    public void Start()
    {
        th = new Thread(Loop) { IsBackground = true, Name = "sender" };
        th.Start();
    }

    // Keeps sending until the queue is empty or the drain time is over.
    public void Stop(TimeSpan drain)
    {
        drainUntil = DateTime.UtcNow + drain;
        if (th != null && !th.Join(drain + TimeSpan.FromSeconds(15))) stopNow = true;
        th?.Join(5000);
    }

    void Loop()
    {
        using var db = OutboxQueue.Open(dbPath);
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        var rnd = new Random();
        double backoff = 0;
        while (!stopNow && DateTime.UtcNow < drainUntil)
        {
            long id; string msgId, body; long tries;
            // M7: a locked database (SQLite busy) is waited out here; before, the exception ended the whole Agent.
            try
            {
                (long, string, string, long)? next = null;
                foreach (var q in new[] {
                    "SELECT id, msg_id, body, tries FROM outbox WHERE status = 0 AND kind = 'canary_alert' ORDER BY id LIMIT 1",   // alerts first
                    "SELECT id, msg_id, body, tries FROM outbox WHERE status = 0 ORDER BY id LIMIT 1" })
                {
                    using var c = db.CreateCommand();
                    c.CommandText = q;
                    using var rd = c.ExecuteReader();
                    if (rd.Read()) { next = (rd.GetInt64(0), rd.GetString(1), rd.GetString(2), rd.GetInt64(3)); break; }
                }
                if (next == null)
                {
                    if (drainUntil != DateTime.MaxValue) break;   // stopping and nothing left
                    Thread.Sleep(100);
                    continue;
                }
                (id, msgId, body, tries) = next.Value;
            }
            catch (SqliteException) { Interlocked.Increment(ref dbErrors); Pause(1); continue; }

            int code;
            string? error = null;
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
                req.Headers.Add("X-Ravyn-Message-Id", msgId);
                if (token != null) req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
                using var resp = http.Send(req);
                code = (int)resp.StatusCode;
            }
            catch (Exception ex) { code = 0; error = ex.GetType().Name + ": " + ex.Message; }

            if (code >= 200 && code < 300)
            {
                // If the row cannot be marked sent, it stays pending and is sent again later: the receiver
                // sees a repeat (same message id, same body), which it answers 200 and does not store twice.
                if (!Update(db, id, "UPDATE outbox SET status = 1, sent_at = $t WHERE id = $id")) { Interlocked.Increment(ref dbErrors); Pause(1); continue; }
                Interlocked.Increment(ref sent);
                ReceiverStatus = "ok";
                Problem(null, "");
                backoff = 0;
                continue;
            }
            if (code is 400 or 422 or 413)
            {
                if (!Update(db, id, "UPDATE outbox SET status = 2, tries = tries + 1, last_error = $e WHERE id = $id", $"HTTP {code}"))
                { Interlocked.Increment(ref dbErrors); Pause(1); continue; }   // not saved: the message is tried again
                Interlocked.Increment(ref setAside);
                log($"Sender: message {msgId} rejected (HTTP {code}); set aside, kept in the queue");
                ReceiverStatus = "rejecting";
                continue;
            }
            Interlocked.Increment(ref failures);
            if (code is 401 or 403)
            {
                ReceiverStatus = $"token refused (HTTP {code})";
                Problem("auth", $"Sender: the receiver refuses the token (HTTP {code}); messages stay in the queue, retried every 60 s");
                Pause(60 * (0.8 + 0.4 * rnd.NextDouble()));
                continue;
            }
            ReceiverStatus = code == 0 ? "unreachable" : $"HTTP {code}";
            if (code >= 400 && code < 500 && code != 408 && code != 429) Problem("http" + code, $"Sender: the receiver answers HTTP {code} (check the url); messages stay in the queue and are retried");
            else if (code == 0) Problem("unreachable", $"Sender: receiver unreachable ({error}); messages stay in the queue and are retried");
            if (error != null && !Update(db, id, "UPDATE outbox SET last_error = $e WHERE id = $id", error)) Interlocked.Increment(ref dbErrors);
            backoff = backoff == 0 ? 1 : Math.Min(60, backoff * 2);
            Pause(backoff * (0.8 + 0.4 * rnd.NextDouble()));
        }
    }

    void Pause(double seconds)
    {
        var until = DateTime.UtcNow.AddSeconds(seconds);
        while (!stopNow && DateTime.UtcNow < until && DateTime.UtcNow < drainUntil) Thread.Sleep(100);
    }

    // false when the database stayed locked past busy_timeout (nothing changed).
    static bool Update(SqliteConnection db, long id, string sql, string? error = null)
    {
        try
        {
            using var c = db.CreateCommand();
            c.CommandText = sql;
            c.Parameters.AddWithValue("$id", id);
            c.Parameters.AddWithValue("$t", Fmt.Iso(DateTime.UtcNow));
            c.Parameters.AddWithValue("$e", (object?)error ?? DBNull.Value);
            c.ExecuteNonQuery();
            return true;
        }
        catch (SqliteException) { return false; }
    }
}

// ======================================================================= M5: test receiver
// Stands in for the Pair 4 endpoint during tests. Stores each new message (fsync) before it answers.
// A message id seen before is a repeat (answered 200, not stored again; a different body is a conflict).
// A new batch that carries an event_uid already stored is a conflict. --reject-every N: every Nth new message is
// answered 422 and not stored (the Agent sets it aside). --token T: a request without "Authorization: Bearer T" gets 401.
// --fail-every N: every Nth new
// message is stored but answered 500, so the Agent has to send it again.
// Files in --recv-out: received.jsonl (one line per stored message), repeats.log, conflicts.log.
static class Receiver
{
    public static int Run(string prefix, string outDir, int failEvery, int rejectEvery = 0, string? token = null)
    {
        Directory.CreateDirectory(outDir);
        string store = Path.Combine(outDir, "received.jsonl");
        var bodyOf = new Dictionary<string, string>(StringComparer.Ordinal);    // message id -> SHA-256 of body
        var uids = new HashSet<string>(StringComparer.Ordinal);
        if (File.Exists(store))
            foreach (var line in File.ReadLines(store))
            {
                if (line.Length == 0) continue;
                using var d = JsonDocument.Parse(line);
                var body = d.RootElement.GetProperty("body");
                string raw = body.GetRawText();
                bodyOf[d.RootElement.GetProperty("message_id").GetString()!] = Sha(raw);
                foreach (var u in BatchUids(body)) uids.Add(u);
            }
        long stored = bodyOf.Count, repeats = 0, conflicts = 0, forced = 0, bad = 0, refused = 0, newSeen = 0;
        using var fs = new FileStream(store, FileMode.Append, FileAccess.Write, FileShare.Read);
        var listener = new HttpListener();
        listener.Prefixes.Add(prefix);
        listener.Start();
        Console.WriteLine($"Test receiver on {prefix}  storing in {outDir}  (already stored: {stored})  fail every: {(failEvery > 0 ? failEvery.ToString(CultureInfo.InvariantCulture) : "off")}  reject every: {(rejectEvery > 0 ? rejectEvery.ToString(CultureInfo.InvariantCulture) : "off")}  token: {(token != null ? "required" : "off")}");
        Console.WriteLine("Press Ctrl+C to stop.");
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; try { listener.Stop(); } catch { } };

        while (listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = listener.GetContext(); } catch { break; }
            int code = 200;
            try
            {
                string text;
                using (var r = new StreamReader(ctx.Request.InputStream, Encoding.UTF8)) text = r.ReadToEnd();
                if (token != null && ctx.Request.Headers["Authorization"] != "Bearer " + token)
                {
                    refused++;
                    ctx.Response.StatusCode = 401; ctx.Response.Close();
                    Console.Write($"\rstored {stored}   repeats {repeats}   forced failures {forced}   conflicts {conflicts}   rejected {bad}   token refused {refused}   ");
                    continue;
                }
                using var doc = JsonDocument.Parse(text);
                var root = doc.RootElement;
                string? id = Str(root, "batch_id") ?? Str(root, "alert_id") ?? Str(root, "heartbeat_id");
                if (id == null) { code = 400; bad++; }
                else if (bodyOf.TryGetValue(id, out var h))
                {
                    repeats++;
                    bool same = h == Sha(text);
                    if (!same) conflicts++;
                    File.AppendAllText(Path.Combine(outDir, same ? "repeats.log" : "conflicts.log"), $"{Fmt.Iso(DateTime.UtcNow)} {(same ? "repeat" : "same id, different body")} {id}\n");
                }
                else if (rejectEvery > 0 && ++newSeen % rejectEvery == 0) { code = 422; bad++; }   // test: rejected, not stored
                else
                {
                    var clash = BatchUids(root).Where(uids.Contains).ToList();
                    if (clash.Count > 0)
                    {
                        conflicts++;
                        File.AppendAllText(Path.Combine(outDir, "conflicts.log"), $"{Fmt.Iso(DateTime.UtcNow)} new message {id} repeats stored event_uid {string.Join(",", clash.Take(5))}\n");
                    }
                    var line = Encoding.UTF8.GetBytes("{\"received_at\":\"" + Fmt.Iso(DateTime.UtcNow) + "\",\"message_id\":" + JsonSerializer.Serialize(id) + ",\"body\":" + text + "}\n");
                    fs.Write(line, 0, line.Length);
                    fs.Flush(true);   // on disk before the answer
                    bodyOf[id] = Sha(text);
                    foreach (var u in BatchUids(root)) uids.Add(u);
                    stored++;
                    if (failEvery > 0 && stored % failEvery == 0) { code = 500; forced++; }
                }
            }
            catch (JsonException) { code = 400; bad++; }
            catch (Exception ex) { code = 500; Console.WriteLine($"\nreceiver error: {ex.Message}"); }
            try { ctx.Response.StatusCode = code; ctx.Response.Close(); } catch { }
            Console.Write($"\rstored {stored}   repeats {repeats}   forced failures {forced}   conflicts {conflicts}   rejected {bad}   token refused {refused}   ");
        }
        Console.WriteLine();
        Console.WriteLine($"Receiver stopped. stored {stored}, repeats {repeats}, forced failures {forced}, conflicts {conflicts}, rejected {bad}");
        return 0;
    }

    static string? Str(JsonElement e, string k) => e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    static string Sha(string s) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    // event_uids of a batch message (alerts repeat batch events on purpose, so they are not counted)
    static IEnumerable<string> BatchUids(JsonElement m)
    {
        if (Str(m, "batch_id") == null || !m.TryGetProperty("events", out var ev) || ev.ValueKind != JsonValueKind.Array) yield break;
        foreach (var e in ev.EnumerateArray()) if (Str(e, "event_uid") is string u) yield return u;
    }
}

// Canary Manager: the clean copies. One file per canary (<canary_id>.bin) in a folder only SYSTEM and
// Administrators can open. A copy is taken only from a canary whose hash matches the manifest.
static class CanaryStore
{
    public static void Prepare(string dir, List<Canary> canaries, Action<string> log)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var sec = new System.Security.AccessControl.DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { System.Security.Principal.WellKnownSidType.LocalSystemSid, System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid })
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(sid, null),
                    System.Security.AccessControl.FileSystemRights.FullControl,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Allow));
            new DirectoryInfo(dir).SetAccessControl(sec);
        }
        catch (Exception ex) { log($"Canary store {dir}: {ex.Message}"); }

        foreach (var c in canaries)
        {
            string safeId = string.Concat(c.Id.Select(ch => char.IsLetterOrDigit(ch) || ch == '-' ? ch : '_'));
            c.StorePath = Path.Combine(dir, safeId + ".bin");
            try
            {
                string? have = File.Exists(c.StorePath) ? Watchdog.Hash(c.StorePath) : null;
                bool haveClean = have != null && string.Equals(have, c.ManifestSha, StringComparison.OrdinalIgnoreCase);
                if (!haveClean && c.IntactAtStart && !c.Gone)
                {
                    File.Copy(c.Path, c.StorePath, true);
                    haveClean = string.Equals(Watchdog.Hash(c.StorePath), c.ManifestSha, StringComparison.OrdinalIgnoreCase);
                }
                c.StoreOk = haveClean;
            }
            catch (Exception ex) { log($"Canary store copy for {c.Path}: {ex.Message}"); }
        }
    }
}