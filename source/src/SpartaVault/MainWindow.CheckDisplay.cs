using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Windows.Graphics;

namespace SpartaVault;

// MainWindow, part: deterministic window placement for the synthetic workflow checks only (issue #11, 1.0 stabilization).
// The checks resize the window to fixed effective widths (660, 1120 and, in longer walkthroughs, up to 1540). A window that
// is minimized, maximized or on a display too small for the request cannot reach that width; a minimized check window
// reproduced the "did not reach the requested width" failures of the December 17 build series. Before each resize the
// check therefore restores its window and places it on a display whose work area holds the request in effective pixels,
// preferring the primary display, and records the displays, the choice and the requested and measured sizes. Only the
// check paths call this; normal window placement is unchanged, and no display setting is read beyond its geometry and DPI.
public sealed partial class MainWindow
{
    private const int CheckWindowHeight = 760;

    [DllImport("shcore.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetDpiForMonitor(IntPtr monitor, int dpiType, out uint dpiX, out uint dpiY);

    /// <summary>Packaged check only: a display the check window can be placed on.</summary>
    private sealed record CheckDisplayInfo(DisplayArea Area, int Index, bool Primary, RectInt32 Work, uint Dpi)
    {
        public double Scale => Dpi / 96.0;
        public double EffectiveWidth => Work.Width / Scale;
        public double EffectiveHeight => Work.Height / Scale;
        public bool Holds(int width, int height) => EffectiveWidth >= width && EffectiveHeight >= height;
        public override string ToString() =>
            $"index={Index} primary={Primary} work={Work.Width}x{Work.Height}px dpi={Dpi} scale={Scale:0.##} " +
            $"effective_work={EffectiveWidth:0}x{EffectiveHeight:0}";
    }

    private static List<CheckDisplayInfo> CheckDisplays()
    {
        var primary = DisplayArea.Primary?.DisplayId.Value;
        var all = DisplayArea.FindAll();
        var displays = new List<CheckDisplayInfo>();
        // Indexed access: enumerating this collection directly is not reliable in the C# projection.
        for (var index = 0; index < all.Count; index++)
        {
            var area = all[index];
            var monitor = Win32Interop.GetMonitorFromDisplayId(area.DisplayId);
            if (GetDpiForMonitor(monitor, 0, out var dpi, out _) != 0 || dpi == 0)
                throw new InvalidOperationException($"The DPI of display {index} is unavailable.");
            displays.Add(new(area, index, area.DisplayId.Value == primary, area.WorkArea, dpi));
        }
        // The primary display first when it is suitable, then the others in system order: the same choice on every run.
        return [.. displays.OrderByDescending(display => display.Primary).ThenBy(display => display.Index)];
    }

    /// <summary>
    /// Restores the check window and places it on the first suitable display for <paramref name="width"/> by
    /// <see cref="CheckWindowHeight"/> effective pixels, then waits for the window and its XAML scale to arrive there.
    /// With no suitable display it fails with an explicit environmental blocker; it never retries a resize.
    /// </summary>
    private async Task PlaceCheckWindow(int width, string reason)
    {
        var log = CheckLog();
        // The check starts as soon as the window exists; its content reports a scale only once it is in the visual tree.
        var loading = Stopwatch.StartNew();
        while (Shell.XamlRoot is null && loading.Elapsed < TimeSpan.FromSeconds(5))
            await Task.Delay(30);
        if (Shell.XamlRoot is null) throw new InvalidOperationException("The check window content did not load.");
        var displays = CheckDisplays();
        var target = displays.FirstOrDefault(display => display.Holds(width, CheckWindowHeight));
        if (target is null)
        {
            await File.AppendAllTextAsync(log, $"check_environment_blocker no display holds {width}x{CheckWindowHeight} effective pixels: " +
                string.Join("; ", displays) + "\n");
            throw new InvalidOperationException(
                $"Environmental blocker: no display can hold the {width}x{CheckWindowHeight} effective-pixel check window.");
        }
        var state = AppWindow.Presenter is OverlappedPresenter overlapped ? overlapped.State.ToString() : AppWindow.Presenter.Kind.ToString();
        var current = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Nearest);
        var onTarget = current?.DisplayId.Value == target.Area.DisplayId.Value;
        if (AppWindow.Presenter is OverlappedPresenter { State: not OverlappedPresenterState.Restored } presenter)
            presenter.Restore();
        // A window already on the chosen display stays where it is; otherwise it moves to that display's work area.
        if (!onTarget)
        {
            var size = AppWindow.Size;
            AppWindow.Move(new(target.Work.X + (int)Math.Round(16 * target.Scale), target.Work.Y + (int)Math.Round(16 * target.Scale)));
            AppWindow.Resize(size);
        }
        var timeout = Stopwatch.StartNew();
        while (timeout.Elapsed < TimeSpan.FromSeconds(3) && !CheckWindowSettled(target))
            await Task.Delay(30);
        await File.AppendAllTextAsync(log, $"check_display reason={reason} requested={width}x{CheckWindowHeight} window_state={state} " +
            $"moved={!onTarget} selected=[{target}] settled={CheckWindowSettled(target)} displays={displays.Count}" +
            (reason == "start" ? " all=[" + string.Join("; ", displays) + "]" : "") + "\n");
        if (!CheckWindowSettled(target))
            throw new InvalidOperationException($"The check window did not settle on display {target.Index} ({DescribeCheckWindow()}).");
    }

    private bool CheckWindowSettled(CheckDisplayInfo target) =>
        AppWindow.Presenter is not OverlappedPresenter { State: not OverlappedPresenterState.Restored } &&
        DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Nearest)?.DisplayId.Value == target.Area.DisplayId.Value &&
        Shell.XamlRoot is { } root && Math.Abs(root.RasterizationScale - target.Scale) < 0.01;

    private string DescribeCheckWindow()
    {
        var state = AppWindow.Presenter is OverlappedPresenter overlapped ? overlapped.State.ToString() : AppWindow.Presenter.Kind.ToString();
        return $"window_state={state} window={AppWindow.Position.X},{AppWindow.Position.Y} {AppWindow.Size.Width}x{AppWindow.Size.Height}px " +
            $"scale={(Shell.XamlRoot?.RasterizationScale ?? 0):0.##} measured={Shell.ActualWidth:0}x{Shell.ActualHeight:0}";
    }
}
