using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Sparta.Core;
using Windows.UI;

namespace SpartaVault;

// Title bar backdrops (Settings > Appearance): a colour gradient with a light line pattern, drawn in code so no image files
// are shipped. The art is dark in both themes, so the title strip uses the dark theme (light text, light accent shield) and the
// caption buttons switch to light colours over it.
public sealed partial class MainWindow
{
    internal static readonly string[] TitleBackdropNames = ["Plain", "Aegean", "Meander", "Blueprint", "Dusk", "Laurel"];
    private const double ArtWidth = 2560, ArtHeight = 40;

    private void ApplyTitleBackdrop(int choice)
    {
        choice = choice is >= 0 and < VaultPreferences.TitleBackdropCount ? choice : 0;
        TitleArt.Children.Clear();
        TitleArt.Background = null;
        var titleBar = AppWindow.TitleBar;
        titleBar.ButtonBackgroundColor = titleBar.ButtonInactiveBackgroundColor = Colors.Transparent;
        if (choice == 0)
        {
            TitleStrip.RequestedTheme = ElementTheme.Default;
            titleBar.ButtonForegroundColor = titleBar.ButtonHoverForegroundColor = titleBar.ButtonInactiveForegroundColor = null;
            titleBar.ButtonHoverBackgroundColor = titleBar.ButtonPressedBackgroundColor = null;
            return;
        }
        var (gradient, canvas) = TitleArtFor(choice);
        TitleArt.Background = gradient;
        TitleArt.Children.Add(canvas);
        TitleArt.SizeChanged -= ClipTitleArt;
        TitleArt.SizeChanged += ClipTitleArt;
        TitleStrip.RequestedTheme = ElementTheme.Dark;
        titleBar.ButtonForegroundColor = titleBar.ButtonHoverForegroundColor = Colors.White;
        titleBar.ButtonInactiveForegroundColor = Color.FromArgb(0xB0, 0xFF, 0xFF, 0xFF);
        titleBar.ButtonHoverBackgroundColor = Color.FromArgb(0x33, 0xFF, 0xFF, 0xFF);
        titleBar.ButtonPressedBackgroundColor = Color.FromArgb(0x55, 0xFF, 0xFF, 0xFF);
    }

    /// <summary>A backdrop's colours from dark to light.</summary>
    private static Color[] BackdropColors(int choice) => (choice switch
    {
        1 => new[] { "0B3D5C", "13708A", "1E9A9C" },
        2 => ["4A1A10", "8C3B1C", "B3702A"],
        3 => ["0E2F5A", "174A86", "1F5FA6"],
        4 => ["2E1A47", "7A3E6B", "D9825B"],
        _ => ["17402A", "2F6B3A", "5E8C3A"]
    }).Select(Hex).ToArray();

    private static (LinearGradientBrush Gradient, Canvas Pattern) TitleArtFor(int choice)
    {
        var stops = BackdropColors(choice);
        Action<Canvas> draw = choice switch { 1 => Waves, 2 => Meander, 3 => Blueprint, 4 => Mountains, _ => Leaves };
        var gradient = new LinearGradientBrush { StartPoint = new(0, 0), EndPoint = new(1, 1) };
        for (var index = 0; index < stops.Length; index++)
            gradient.GradientStops.Add(new GradientStop { Color = stops[index], Offset = index / (double)(stops.Length - 1) });
        var canvas = new Canvas { Width = ArtWidth, Height = ArtHeight, HorizontalAlignment = HorizontalAlignment.Left };
        draw(canvas);
        return (gradient, canvas);
    }

    /// <summary>Settings > Appearance: one swatch per backdrop, each a small live sample of the art.</summary>
    private static (FrameworkElement View, Func<int> Read) TitleBackdropPicker(int current) =>
        SwatchPicker("Title bar background", TitleBackdropNames, current, 132, 40, (index, sample) =>
        {
            var (gradient, canvas) = TitleArtFor(index);
            sample.Background = gradient;
            sample.Children.Add(canvas);
        });

    /// <summary>A labelled grid of samples with one selection. Choice 0 is Plain and has an empty sample.</summary>
    /// <param name="draw">Fills the sample of a choice above 0. Runs again when the theme changes.</param>
    private static (FrameworkElement View, Func<int> Read) SwatchPicker(string label, string[] names, int current, double width,
        double height, Action<int, Grid> draw)
    {
        var choices = new GridView { SelectionMode = ListViewSelectionMode.Single, IsItemClickEnabled = false };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(choices, label);
        for (var index = 0; index < names.Length; index++)
        {
            var choice = index;
            var sample = new Grid { Width = width, Height = height, CornerRadius = new CornerRadius(4),
                Clip = new RectangleGeometry { Rect = new(0, 0, width, height) } };
            if (choice == 0)
            {
                sample.Children.Add(new Border { Style = SpartaStyle("SpartaMeterTrack"), CornerRadius = new CornerRadius(4) });
            }
            else
            {
                draw(choice, sample);
                sample.ActualThemeChanged += (_, _) => { sample.Children.Clear(); draw(choice, sample); };
            }
            var item = new GridViewItem { Margin = new Thickness(0, 0, 8, 8), Content = new StackPanel { Spacing = 4, Margin = new Thickness(4),
                Children = { sample, new TextBlock { Text = names[index], HorizontalAlignment = HorizontalAlignment.Center } } } };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(item, names[index]);
            choices.Items.Add(item);
        }
        choices.SelectedIndex = current >= 0 && current < names.Length ? current : 0;
        var view = new StackPanel { Spacing = 6, Children = { choices } };
        return (view, () => Math.Max(0, choices.SelectedIndex));
    }

    private static void ClipTitleArt(object sender, SizeChangedEventArgs args) =>
        ((Grid)sender).Clip = new RectangleGeometry { Rect = new(0, 0, args.NewSize.Width, args.NewSize.Height) };

    private static Color Hex(string rgb) => Color.FromArgb(0xFF, Convert.ToByte(rgb[..2], 16), Convert.ToByte(rgb[2..4], 16),
        Convert.ToByte(rgb[4..], 16));

    private static SolidColorBrush Light(byte alpha) => new(Color.FromArgb(alpha, 0xFF, 0xFF, 0xFF));

    private static Polyline Line(byte alpha, double thickness, IEnumerable<(double X, double Y)> points)
    {
        var line = new Polyline { Stroke = Light(alpha), StrokeThickness = thickness, StrokeLineJoin = PenLineJoin.Round };
        foreach (var (x, y) in points) line.Points.Add(new(x, y));
        return line;
    }

    // Aegean: overlapping sea swells.
    private static void Waves(Canvas canvas)
    {
        for (var wave = 0; wave < 4; wave++)
        {
            var period = 180 + wave * 47.0;
            var baseline = 9 + wave * 8.5;
            canvas.Children.Add(Line((byte)(44 - wave * 6), 1.4, Enumerable.Range(0, (int)(ArtWidth / 6) + 1)
                .Select(step => (step * 6.0, baseline + 4.5 * Math.Sin((step * 6.0 + wave * 63) / period * 2 * Math.PI)))));
        }
    }

    // Meander: the Greek key, a running border pattern of classical Greece.
    private static void Meander(Canvas canvas)
    {
        const double unit = 4, top = 8;
        var points = new List<(double, double)>();
        for (var x = 0.0; x < ArtWidth; x += 6 * unit)
        {
            points.AddRange(new (double, double)[] { (x, top + 6 * unit), (x, top), (x + 4 * unit, top), (x + 4 * unit, top + 4 * unit),
                (x + 2 * unit, top + 4 * unit), (x + 2 * unit, top + 2 * unit), (x + 3 * unit, top + 2 * unit),
                (x + 3 * unit, top + 3 * unit), (x + 3 * unit, top + 2 * unit), (x + 2 * unit, top + 2 * unit),
                (x + 2 * unit, top + 4 * unit), (x + 4 * unit, top + 4 * unit), (x + 4 * unit, top + 6 * unit), (x + 6 * unit, top + 6 * unit) });
        }
        canvas.Children.Add(Line(46, 1.5, points));
        canvas.Children.Add(Line(30, 1, new (double, double)[] { (0, top - 4), (ArtWidth, top - 4) }));
        canvas.Children.Add(Line(30, 1, new (double, double)[] { (0, top + 6 * unit + 4), (ArtWidth, top + 6 * unit + 4) }));
    }

    // Blueprint: a drafting grid with a few construction circles.
    private static void Blueprint(Canvas canvas)
    {
        for (var x = 0.0; x <= ArtWidth; x += 10)
            canvas.Children.Add(Line(x % 50 == 0 ? (byte)34 : (byte)16, 1, new (double, double)[] { (x, 0), (x, ArtHeight) }));
        for (var y = 0.0; y <= ArtHeight; y += 10)
            canvas.Children.Add(Line(y % 50 == 0 ? (byte)34 : (byte)16, 1, new (double, double)[] { (0, y), (ArtWidth, y) }));
        foreach (var (x, size) in new[] { (420.0, 64.0), (760.0, 30.0), (1180.0, 90.0), (1640.0, 48.0), (2100.0, 72.0) })
        {
            var circle = new Ellipse { Width = size, Height = size, Stroke = Light(40), StrokeThickness = 1 };
            Canvas.SetLeft(circle, x - size / 2);
            Canvas.SetTop(circle, ArtHeight / 2 - size / 2);
            canvas.Children.Add(circle);
        }
    }

    // Dusk: layered ridges against the evening sky.
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5394",
        Justification = "Decoration only: a fixed seed draws the same hills every time.")]
    private static void Mountains(Canvas canvas)
    {
        var random = new Random(7);
        foreach (var (alpha, height) in new[] { ((byte)26, 18.0), ((byte)40, 12.0) })
        {
            var ridge = new Polygon { Fill = new SolidColorBrush(Color.FromArgb(alpha, 0x10, 0x05, 0x20)) };
            ridge.Points.Add(new(0, ArtHeight));
            for (var x = 0.0; x <= ArtWidth; x += 60 + random.Next(60))
                ridge.Points.Add(new(x, ArtHeight - height - random.Next((int)height)));
            ridge.Points.Add(new(ArtWidth, ArtHeight));
            canvas.Children.Add(ridge);
        }
        for (var star = 0; star < 60; star++)
        {
            var dot = new Ellipse { Width = 2, Height = 2, Fill = Light((byte)(60 + random.Next(60))) };
            Canvas.SetLeft(dot, random.Next((int)ArtWidth));
            Canvas.SetTop(dot, 3 + random.Next(14));
            canvas.Children.Add(dot);
        }
    }

    // Laurel: a running garland of leaves.
    private static void Leaves(Canvas canvas)
    {
        canvas.Children.Add(Line(36, 1.2, Enumerable.Range(0, (int)(ArtWidth / 8) + 1)
            .Select(step => (step * 8.0, 20 + 5 * Math.Sin(step * 8.0 / 120 * 2 * Math.PI)))));
        for (var x = 10.0; x < ArtWidth; x += 26)
        {
            var y = 20 + 5 * Math.Sin(x / 120 * 2 * Math.PI);
            foreach (var side in new[] { -1, 1 })
            {
                var leaf = new Ellipse { Width = 12, Height = 5, Fill = Light(34),
                    RenderTransformOrigin = new(0, 0.5), RenderTransform = new RotateTransform { Angle = side * 35 - 10 } };
                Canvas.SetLeft(leaf, x);
                Canvas.SetTop(leaf, y - 2.5);
                canvas.Children.Add(leaf);
            }
        }
    }
}
