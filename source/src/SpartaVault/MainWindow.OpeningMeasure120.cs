using System.Diagnostics;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// Packaged check of 1.2.0 WP1 (tests/Test-OpeningUi120.ps1, --opening-measure): how long opening takes and how long it blocks the UI
// thread, with a synthetic vault of 1,000 entries and the default Argon2id settings.
public sealed partial class MainWindow
{
    /// <summary>Asks the UI thread to answer every few milliseconds from another thread and keeps the longest delay.</summary>
    private sealed class UiStallMonitor : IDisposable
    {
        private readonly DispatcherQueue queue;
        private readonly Thread thread;
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private volatile bool stop;
        private long longest, longestAt;
        internal UiStallMonitor(DispatcherQueue queue)
        {
            this.queue = queue;
            thread = new Thread(Watch) { IsBackground = true, Priority = ThreadPriority.AboveNormal, Name = "UI stall monitor" };
            thread.Start();
        }
        internal double LongestMs => Interlocked.Read(ref longest) / 1000.0;
        internal double LongestAtMs => Interlocked.Read(ref longestAt) / 1000.0;
        internal readonly System.Collections.Concurrent.ConcurrentQueue<string> Stalls = new();
        internal double ElapsedMs => clock.Elapsed.TotalMilliseconds;
        private void Watch()
        {
            using var answered = new AutoResetEvent(false);
            while (!stop)
            {
                var asked = clock.Elapsed;
                if (!queue.TryEnqueue(DispatcherQueuePriority.High, () => answered.Set())) return;
                answered.WaitOne();
                var delay = (long)(clock.Elapsed - asked).TotalMicroseconds;
                if (delay > Interlocked.Read(ref longest)) { Interlocked.Exchange(ref longest, delay); Interlocked.Exchange(ref longestAt, (long)asked.TotalMicroseconds); }
                if (delay >= 25_000) Stalls.Enqueue($"{asked.TotalMilliseconds:0}+{delay / 1000}");
                Thread.Sleep(4);
            }
        }
        public void Dispose() { stop = true; thread.Join(2000); }
    }

    private const string OpeningPassword = "Synthetic opening fixture 120!";

    private async Task<string> CreateOpeningFixture(string folder, int count)
    {
        var path = Path.Combine(folder, "opening-" + count + ".kdbx");
        await using var session = new VaultSession();
        var created = await session.CreateAsync(path, "Synthetic opening", OpeningPassword);
        var groups = new List<Guid>();
        for (var index = 0; index < 20; index++) groups.Add(await session.CreateGroupAsync(created.RootGroup, $"Synthetic group {index:00}"));
        for (var index = 0; index < count; index++)
            await session.UpdateEntryAsync(new(null, groups[index % groups.Count], $"Synthetic entry {index:0000}", $"user{index}@example.test",
                $"https://site{index}.example.test/", "Synthetic notes", $"Synthetic secret {index}"));
        await session.SaveAsync();
        return path;
    }

    private async Task<int> MeasureOpening120(string folder, string log)
    {
        void Line(string text) => File.AppendAllText(log, "v120_opening_" + text + Environment.NewLine);
        var path = await CreateOpeningFixture(folder, 1000);
        var stored = profileStore.Save(new(Guid.NewGuid(), "Synthetic opening", path, null, null));
        await RequestLock();
        await WaitFor(() => !busy && !model.IsUnlocked, "locked");
        // Where the time goes in Core alone, without any UI work.
        var kdf = await Sparta.Kdbx.KdbxSettings.Default.BenchmarkAsync();
        var core = Stopwatch.StartNew();
        await using (var session = new VaultSession()) await session.OpenAsync(path, OpeningPassword);
        Line($"core total_ms={core.ElapsedMilliseconds} key_derivation_ms={kdf.TotalMilliseconds:0}");
        for (var round = 1; round <= 5; round++)
        {
            var opening = Execute(() => UnlockProfile(stored));
            await WaitFor(() => currentScreen is not null && VisibleElements(ScreenHost).OfType<PasswordBox>().Any(), "unlock screen");
            VisibleElements(ScreenHost).OfType<PasswordBox>().First().Password = OpeningPassword;
            await Task.Delay(300);
            using var monitor = new UiStallMonitor(DispatcherQueue);
            InvokeScreenButton("Unlock");
            await opening;
            var total = monitor.ElapsedMs;
            var during = monitor.LongestMs;
            await Task.Delay(700);
            Line($"round={round} total_ms={total:0} longest_ui_block_ms={during:0} at_ms={monitor.LongestAtMs:0} longest_after_ms={monitor.LongestMs:0} entries={model.Entries.Count} stalls={string.Join(',', monitor.Stalls)}");
            await RequestLock();
            await WaitFor(() => !busy && !model.IsUnlocked, "locked again");
        }
        Line("complete=True");
        return 0;
    }
}
