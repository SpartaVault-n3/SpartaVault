using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.UI;

namespace SpartaVault;

// MainWindow, part (1.1.9): the vault background, chosen in Settings > Appearance independently of the title bar background. Each is a colour family and a motif, pale on the light theme and deep on the dark theme, drawn in code so no image
// files are shipped. Plain and Windows high contrast have none.
// On the locked screen the vault list has its own solid card. 1.2.0: the same drawing also lies behind the unlocked workspace and the
// Open Vault and Unlock Vault screens, under a veil in the window's own colour. It is drawn again only when the choice or the theme
// changes: searches, synchronization and entry changes never touch it.
public sealed partial class MainWindow
{
    internal static readonly string[] HomeBackgroundNames =
        ["Plain", "Aegean", "Meander", "Blueprint", "Dusk", "Laurel", "Aurora", "Starlight", "Contours", "Pines", "Blossom", "Facets"];
    private const double SceneWidth = 3840, SceneHeight = 1000, HaloSize = 720;

    /// <summary>The scene's drawing colour at an opacity: the one that suits the theme, or one of the family (0 dark to 2 light).</summary>
    private delegate SolidColorBrush SceneInk(double opacity, int? tone = null);

    private Microsoft.UI.System.ThemeSettings? contrast;

    /// <summary>1.2.0: a Windows contrast theme turned on or off while Sparta Vault runs removes the picture at once, or brings it back.</summary>
    private void FollowHighContrast()
    {
        contrast = Microsoft.UI.System.ThemeSettings.CreateForWindowId(AppWindow.Id);
        var last = contrast.HighContrast;
        contrast.Changed += (settings, _) =>
        {
            if (settings.HighContrast == last) return;
            last = settings.HighContrast;
            ApplyHomeScene();
            ShowScene();
        };
    }

    private bool HighContrastNow => highContrastForCheck ?? contrast?.HighContrast ?? new Windows.UI.ViewManagement.AccessibilitySettings().HighContrast;
    private bool? highContrastForCheck; // Set by the packaged check only, which cannot change the Windows setting.

    /// <summary>Draws the chosen background, and the shield in its colours, for the current theme.</summary>
    private void ApplyHomeScene()
    {
        var choice = preferences.HomeBackground is > 0 and < Sparta.Core.VaultPreferences.HomeBackgroundCount
            ? preferences.HomeBackground : 0;
        HomeIllustration.Children.Clear();
        HomeIllustration.Children.Add(HeroArt(HeroKind.Locked, 264, choice == 0 || !preferences.BackgroundOnLocked ? null : SceneColors(choice)));
        HomeScene.Children.Clear();
        HomeScene.Background = null;
        var highContrast = HighContrastNow;
        ApplyOpeningScene(preferences.BackgroundOnOpening ? choice : 0, highContrast);
        EntriesPane.ClearValue(Border.BackgroundProperty);
        EditorSurface.ClearValue(Border.BackgroundProperty);
        if (choice == 0 || highContrast || !preferences.BackgroundOnLocked && !preferences.BackgroundOnWorkspace) return;
        var dark = Shell.ActualTheme == ElementTheme.Dark;
        // The window's own colour over the drawing; a second layer where the text is dense or is being edited.
        SolidColorBrush Surface(byte alpha) => new(dark ? Color.FromArgb(alpha, 0x20, 0x20, 0x20) : Color.FromArgb(alpha, 0xF9, 0xF9, 0xF9));
        SceneVeil.Background = Surface(dark ? (byte)0x8C : (byte)0x99);
        if (preferences.BackgroundOnWorkspace)
        {
            EntriesPane.Background = Surface(0x80);
            EditorSurface.Background = Surface(0xB3);
        }
        var (sky, scene, halo) = SceneFor(choice, dark);
        HomeScene.Background = sky;
        HomeScene.Children.Add(scene);
        HomeScene.Children.Add(halo);
        PlaceHomeScene(HomeScene.ActualWidth, HomeScene.ActualHeight);
    }

    private const string OpenVaultTitle = "Open Vault", UnlockVaultTitle = "Unlock Vault";

    /// <summary>1.2.0: shows the background where Settings > Appearance wants it: on the locked screen, behind the screens that choose and
    /// unlock a vault, and in the unlocked workspace. Only visibility and place change here; nothing is drawn again.</summary>
    private void ShowScene()
    {
        var locked = LockedHome.Visibility == Visibility.Visible;
        var workspace = Workspace.Visibility == Visibility.Visible || !locked && ShowsPreviousVault && ScreenHost.Visibility == Visibility.Collapsed;
        var choosing = ScreenHost.Visibility == Visibility.Visible && !locked && !workspace &&
            Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(ScreenHost) is OpenVaultTitle or UnlockVaultTitle or WelcomeTitle;
        var shown = (locked || choosing) && preferences.BackgroundOnLocked || workspace && preferences.BackgroundOnWorkspace;
        var row = locked ? 2 : 1;
        if (Grid.GetRow(HomeScene) != row)
        {
            Grid.SetRow(HomeScene, row);
            Grid.SetRowSpan(HomeScene, 6 - row);
        }
        HomeScene.Visibility = shown ? Visibility.Visible : Visibility.Collapsed;
        SceneVeil.Visibility = shown && !locked && HomeScene.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        PlaceHalo();
    }

    /// <summary>A background's colours from dark to light, used by its scene and by the shield.</summary>
    private static Color[] SceneColors(int choice) => choice switch
    {
        3 => [Hex("0E2F5A"), Hex("174A86"), Hex("5B97DC")],
        6 => [Hex("1B2A52"), Hex("1F7F78"), Hex("58C08F")],
        7 => [Hex("1C2050"), Hex("3F4C9E"), Hex("8494E6")],
        8 => [Hex("3A3226"), Hex("7D6B45"), Hex("B8A06A")],
        9 => [Hex("12302F"), Hex("2F5D57"), Hex("7FA69A")],
        10 => [Hex("571D3B"), Hex("B0517A"), Hex("E79AB5")],
        11 => [Hex("1F2933"), Hex("4A5B6C"), Hex("8FA3B5")],
        _ => BackdropColors(choice)
    };

    /// <summary>A background in two layers: the scene follows the lower edge of the window, the halo stays behind the shield.</summary>
    private static (Brush Sky, Canvas Scene, Canvas Halo) SceneFor(int choice, bool dark)
    {
        var colors = SceneColors(choice);
        var ground = dark ? Color.FromArgb(0xFF, 0x18, 0x1A, 0x1E) : Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF);
        // How much of the colour shows from the top to the bottom of the screen.
        double[] strength = dark ? [0.30, 0.42, 0.58] : [0.06, 0.14, 0.30];
        var sky = new LinearGradientBrush { StartPoint = new(0.2, 0), EndPoint = new(0.6, 1) };
        for (var index = 0; index < colors.Length; index++)
            sky.GradientStops.Add(new GradientStop { Color = Blend(ground, colors[dark ? 0 : index], strength[index]), Offset = index / 2.0 });

        var scene = new Canvas { Width = SceneWidth, Height = SceneHeight };
        var halo = new Canvas { Width = HaloSize, Height = HaloSize };
        SolidColorBrush Ink(double opacity, int? tone = null)
        {
            var color = colors[tone ?? (dark ? 2 : 1)];
            return new(Color.FromArgb((byte)(255 * opacity), color.R, color.G, color.B));
        }
        Action<Canvas, Canvas, SceneInk> draw = choice switch
        {
            1 => SceneSwells, 2 => SceneMeander, 3 => SceneBlueprint, 4 => SceneRidges, 5 => SceneLaurel, 6 => SceneAurora,
            7 => SceneStarlight, 8 => SceneContours, 9 => ScenePines, 10 => SceneBlossom, _ => SceneFacets
        };
        draw(scene, halo, Ink);
        return (sky, scene, halo);
    }

    /// <summary>Settings > Appearance: one swatch per background, each the real scene at a small size in the current theme.</summary>
    private static (FrameworkElement View, Func<int> Read) HomeBackgroundPicker(int current, bool dark)
    {
        const double width = 132, height = 80, scale = 0.12;
        return SwatchPicker("Vault background", HomeBackgroundNames, current, width, height, (index, sample) =>
        {
            var (sky, scene, halo) = SceneFor(index, sample.IsLoaded ? sample.ActualTheme == ElementTheme.Dark : dark);
            sample.Background = sky;
            Canvas.SetLeft(scene, (width / scale - SceneWidth) / 2);
            Canvas.SetTop(scene, height / scale - SceneHeight);
            Canvas.SetLeft(halo, (width / scale - HaloSize) / 2);
            Canvas.SetTop(halo, (height / scale - HaloSize) / 2);
            sample.Children.Add(new Canvas { Children = { scene, halo }, RenderTransform = new ScaleTransform { ScaleX = scale, ScaleY = scale } });
        });
    }

    private void ArrangeHomeScene(object sender, SizeChangedEventArgs args) => PlaceHomeScene(args.NewSize.Width, args.NewSize.Height);

    /// <summary>Keeps the ground on the lower edge and the halo behind the shield, whatever the window size.</summary>
    private void PlaceHomeScene(double width, double height)
    {
        HomeScene.Clip = new RectangleGeometry { Rect = new(0, 0, width, height) };
        if (HomeScene.Children is not [Canvas scene, Canvas halo]) return;
        Canvas.SetLeft(scene, (width - SceneWidth) / 2);
        Canvas.SetTop(scene, height - SceneHeight);
        PlaceHalo();
        var content = (FrameworkElement)HomeIllustration.Parent;
        var shield = (width + Math.Min(content.MaxWidth, width)) / 2 - 32 - HomeIllustration.Width / 2;
        Canvas.SetLeft(halo, shield - HaloSize / 2);
        Canvas.SetTop(halo, (height - HaloSize) / 2);
    }

    // The shield is the right column of the centred content (MainWindow.xaml), and is hidden in a narrow window and when unlocked.
    private void PlaceHalo()
    {
        if (HomeScene.Children is [_, Canvas halo])
            halo.Visibility = LockedHome.Visibility == Visibility.Visible ? HomeIllustration.Visibility : Visibility.Collapsed;
    }

    private static Color Blend(Color ground, Color color, double amount)
    {
        byte Mix(byte from, byte to) => (byte)Math.Round(from + (to - from) * amount);
        return Color.FromArgb(0xFF, Mix(ground.R, color.R), Mix(ground.G, color.G), Mix(ground.B, color.B));
    }

    private static void AddLine(Canvas scene, Brush stroke, double thickness, IEnumerable<(double X, double Y)> points)
    {
        var line = new Polyline { Stroke = stroke, StrokeThickness = thickness, StrokeLineJoin = PenLineJoin.Round };
        foreach (var (x, y) in points) line.Points.Add(new(x, y));
        scene.Children.Add(line);
    }

    private static void AddCircle(Canvas scene, double x, double y, double size, Brush? stroke, Brush? fill = null)
    {
        var circle = new Ellipse { Width = size, Height = size, Stroke = stroke, StrokeThickness = 1.5, Fill = fill };
        Canvas.SetLeft(circle, x - size / 2);
        Canvas.SetTop(circle, y - size / 2);
        scene.Children.Add(circle);
    }

    /// <summary>A shape filled from an upper edge down to the bottom of the scene.</summary>
    private static void AddGround(Canvas scene, Brush fill, IEnumerable<(double X, double Y)> edge)
    {
        var shape = new Polygon { Fill = fill };
        shape.Points.Add(new(0, SceneHeight));
        foreach (var (x, y) in edge) shape.Points.Add(new(x, y));
        shape.Points.Add(new(SceneWidth, SceneHeight));
        scene.Children.Add(shape);
    }

    // Aegean: sea swells under a pale sun.
    private static void SceneSwells(Canvas scene, Canvas halo, SceneInk ink)
    {
        AddCircle(halo, HaloSize / 2, HaloSize / 2, 400, null, ink(0.05));
        for (var wave = 0; wave < 5; wave++)
        {
            var (period, height, top) = (620 + wave * 130.0, 26 - wave * 2.0, SceneHeight - 230 + wave * 44);
            AddGround(scene, ink(0.07 + wave * 0.015), Enumerable.Range(0, (int)(SceneWidth / 20) + 1)
                .Select(step => (step * 20.0, top + height * Math.Sin((step * 20.0 + wave * 210) / period * 2 * Math.PI))));
        }
    }

    // Meander: a wide Greek key border along the lower edge, with fine rules.
    private static void SceneMeander(Canvas scene, Canvas halo, SceneInk ink)
    {
        const double unit = 14, top = SceneHeight - 130;
        var key = new List<(double, double)>();
        for (var x = 0.0; x < SceneWidth; x += 6 * unit)
            key.AddRange(new (double, double)[] { (x, top + 5 * unit), (x, top), (x + 5 * unit, top), (x + 5 * unit, top + 4 * unit), (x + 2 * unit, top + 4 * unit),
                (x + 2 * unit, top + 2 * unit), (x + 3.5 * unit, top + 2 * unit), (x + 2 * unit, top + 2 * unit), (x + 2 * unit, top + 4 * unit),
                (x + 5 * unit, top + 4 * unit), (x + 5 * unit, top + 5 * unit), (x + 6 * unit, top + 5 * unit) });
        AddLine(scene, ink(0.26), 4, key);
        foreach (var y in new[] { top - 18, top - 26, top + 5 * unit + 18, top + 5 * unit + 26 })
            AddLine(scene, ink(0.18), 1.5, new (double, double)[] { (0, y), (SceneWidth, y) });
        for (var ring = 0; ring < 4; ring++) AddCircle(halo, HaloSize / 2, HaloSize / 2, 340 + ring * 90, ink(0.12));
    }

    // Blueprint: a drafting grid with construction circles.
    private static void SceneBlueprint(Canvas scene, Canvas halo, SceneInk ink)
    {
        for (var x = 0.0; x <= SceneWidth; x += 32) AddLine(scene, ink(x % 160 == 0 ? 0.16 : 0.07), 1, new (double, double)[] { (x, 0), (x, SceneHeight) });
        for (var y = SceneHeight; y >= 0; y -= 32) AddLine(scene, ink((SceneHeight - y) % 160 == 0 ? 0.16 : 0.07), 1, new (double, double)[] { (0, y), (SceneWidth, y) });
        foreach (var size in new[] { 360.0, 520.0 }) AddCircle(halo, HaloSize / 2, HaloSize / 2, size, ink(0.22));
        foreach (var (x, y, size) in new[] { (-520.0, 160.0, 260.0), (-660, 520, 150), (700, 120, 200) })
            AddCircle(scene, SceneWidth / 2 + x, SceneHeight - y, size, ink(0.22));
    }

    // Dusk: a low sun and layered ridges.
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5394",
        Justification = "Decoration only: a fixed seed draws the same hills every time.")]
    private static void SceneRidges(Canvas scene, Canvas halo, SceneInk ink)
    {
        AddCircle(halo, HaloSize / 2, HaloSize / 2, 380, null, ink(0.10));
        var random = new Random(7); // A fixed seed: decoration only, the same ridges every time.
        foreach (var (top, height, opacity) in new[] { (300, 120, 0.09), (210, 90, 0.13), (120, 60, 0.18) })
        {
            var ridge = new List<(double, double)>();
            for (var x = 0.0; x <= SceneWidth + 200; x += 110 + random.Next(120))
                ridge.Add((x, SceneHeight - top + (ridge.Count % 2 == 0 ? 0 : -height) + random.Next(height / 2)));
            AddGround(scene, ink(opacity), ridge);
        }
    }

    // Laurel: a wreath around the shield, and a garland along the lower edge.
    private static void SceneLaurel(Canvas scene, Canvas halo, SceneInk ink)
    {
        void Branch(Canvas layer, Func<double, (double X, double Y)> at, int leaves, double size)
        {
            AddLine(layer, ink(0.20), 2.5, Enumerable.Range(0, 61).Select(step => at(step / 60.0)));
            for (var index = 1; index <= leaves; index++)
            {
                var (from, to) = (at((index - 0.5) / leaves), at(index / (double)leaves));
                var direction = Math.Atan2(to.Y - from.Y, to.X - from.X) * 180 / Math.PI;
                foreach (var side in new[] { -1, 1 })
                {
                    var leaf = new Ellipse { Width = size, Height = size * 0.36, Fill = ink(0.15), RenderTransformOrigin = new(0, 0.5),
                        RenderTransform = new RotateTransform { Angle = direction + side * 38 } };
                    Canvas.SetLeft(leaf, from.X);
                    Canvas.SetTop(leaf, from.Y - size * 0.18);
                    layer.Children.Add(leaf);
                }
            }
        }
        foreach (var side in new[] { -1, 1 })
            Branch(halo, t => (HaloSize / 2 + side * 185 * Math.Sin(t * Math.PI * 0.86), HaloSize / 2 + 185 * Math.Cos(t * Math.PI * 0.86)), 13, 46);
        Branch(scene, t => (t * SceneWidth, SceneHeight - 40 + 14 * Math.Sin(t * SceneWidth / 420 * 2 * Math.PI)), 90, 46);
    }

    /// <summary>A repeatable sequence for decoration: a fixed seed draws the same picture every time.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5394", Justification = "Decoration only, never a secret.")]
    private static Func<double, double, double> Scatter(int seed)
    {
        var random = new Random(seed);
        return (from, to) => from + random.NextDouble() * (to - from);
    }

    // Aurora: curtains of light over a dark shore, under a few stars.
    private static void SceneAurora(Canvas scene, Canvas halo, SceneInk ink)
    {
        var next = Scatter(11);
        for (var star = 0; star < 160; star++) AddCircle(scene, next(0, SceneWidth), next(0, SceneHeight - 260), next(1.5, 4), null, ink(0.35));
        foreach (var (top, depth, period, shift, tone) in new[] { (180.0, 420.0, 900.0, 0.0, 2), (300, 380, 1240, 400, 1), (90, 340, 1500, 900, 0) })
        {
            // Ribbons inside each other: the light fades softly at both edges and has no seams.
            const int ribbons = 14;
            double Edge(double x) => top + 70 * Math.Sin((x + shift) / period * 2 * Math.PI) + 26 * Math.Sin((x + shift) / 310 * 2 * Math.PI);
            for (var ribbon = 0; ribbon < ribbons; ribbon++)
            {
                var (from, to) = (depth * 0.6 * ribbon / ribbons, depth * (1 - 0.3 * ribbon / ribbons));
                var shape = new Polygon { Fill = ink(0.036, tone) };
                for (var x = 0.0; x <= SceneWidth; x += 20) shape.Points.Add(new(x, Edge(x) + from));
                for (var x = SceneWidth; x >= 0; x -= 20) shape.Points.Add(new(x, Edge(x) + to));
                scene.Children.Add(shape);
            }
        }
        foreach (var (top, opacity) in new[] { (120.0, 0.22), (64, 0.34) })
            AddGround(scene, ink(opacity, 1), Enumerable.Range(0, 97).Select(step => (step * 40.0,
                SceneHeight - top + 22 * Math.Sin(step * 40.0 / (380 + top) * 2 * Math.PI) + 9 * Math.Sin(step * 40.0 / 170 * 2 * Math.PI))));
        AddCircle(halo, HaloSize / 2, HaloSize / 2, 380, null, ink(0.07));
    }

    // Starlight: constellations, and orbits around the shield.
    private static void SceneStarlight(Canvas scene, Canvas halo, SceneInk ink)
    {
        var next = Scatter(23);
        for (var star = 0; star < 700; star++) AddCircle(scene, next(0, SceneWidth), next(0, SceneHeight), next(2, 5.5), null, ink(next(0.25, 0.7)));
        // Star positions of the Plough, Orion and Cassiopeia, drawn freely.
        (double X, double Y)[][] figures =
        [
            [(0, 40), (70, 0), (130, 26), (196, 50), (214, 118), (316, 124), (322, 44), (196, 50)],
            [(0, 0), (36, 130), (20, 270), (140, 290), (100, 138), (118, 10), (0, 0)],
            [(0, 60), (60, 0), (118, 66), (186, 26), (232, 104)]
        ];
        foreach (var (figure, x, y, size) in new[] { (0, -430.0, 650.0, 0.9), (2, -330, 150, 1.0), (1, 640, 560, 1.1), (1, -860, 480, 1.0), (0, 1100, 330, 1.0), (2, -1500, 420, 1.2) })
        {
            var stars = figures[figure].Select(star => (X: SceneWidth / 2 + x + star.X * size, Y: SceneHeight - y + star.Y * size)).ToArray();
            AddLine(scene, ink(0.30), 1.5, stars);
            foreach (var star in stars) AddCircle(scene, star.X, star.Y, 9, null, ink(0.75));
        }
        foreach (var (size, turn) in new[] { (350.0, 0.6), (470, 2.4), (600, 4.1) })
        {
            AddCircle(halo, HaloSize / 2, HaloSize / 2, size, ink(0.24));
            AddCircle(halo, HaloSize / 2 + size / 2 * Math.Cos(turn), HaloSize / 2 + size / 2 * Math.Sin(turn), 12, null, ink(0.55));
        }
    }

    // Contours: the height lines of a map, rising to a summit.
    private static void SceneContours(Canvas scene, Canvas halo, SceneInk ink)
    {
        for (var line = 0; line < 46; line++)
        {
            var radius = 60 + line * 48.0;
            AddLine(scene, ink(line % 5 == 0 ? 0.34 : 0.17), line % 5 == 0 ? 2 : 1.2, Enumerable.Range(0, 181).Select(step =>
            {
                var angle = step * Math.PI / 90;
                var reach = radius * (1 + 0.10 * Math.Sin(3 * angle + radius / 520) + 0.06 * Math.Sin(5 * angle - radius / 470));
                return (SceneWidth / 2 + 180 + 1.35 * reach * Math.Cos(angle), SceneHeight - 330 + reach * Math.Sin(angle));
            }));
        }
    }

    // Pines: rows of trees in mist, under a pale moon.
    private static void ScenePines(Canvas scene, Canvas halo, SceneInk ink)
    {
        var next = Scatter(31);
        AddCircle(halo, HaloSize / 2, HaloSize / 2, 390, null, ink(0.10));
        foreach (var (foot, size, opacity) in new[] { (230.0, 110.0, 0.12), (130, 160, 0.18), (20, 220, 0.28) })
        {
            // One outline for the whole row, so overlapping trees do not add up to darker patches.
            var row = new List<(double, double)>();
            for (var x = 0.0; x < SceneWidth; )
            {
                var (tall, y) = (size * next(0.65, 1.15), SceneHeight - foot);
                var half = tall * 0.24;
                row.AddRange(new (double, double)[] { (x, y), (x + half * 0.55, y - tall * 0.34), (x + half * 0.28, y - tall * 0.34), (x + half * 0.78, y - tall * 0.66),
                    (x + half * 0.55, y - tall * 0.66), (x + half, y - tall), (x + half * 1.45, y - tall * 0.66), (x + half * 1.22, y - tall * 0.66),
                    (x + half * 1.72, y - tall * 0.34), (x + half * 1.45, y - tall * 0.34), (x + half * 2, y) });
                x += half * 2 + next(0, size * 0.12);
            }
            AddGround(scene, ink(opacity), row);
        }
    }

    // Blossom: cherry flowers along the lower edge, and petals in the air.
    private static void SceneBlossom(Canvas scene, Canvas halo, SceneInk ink)
    {
        var next = Scatter(47);
        void Petal(double x, double y, double size, double angle, double opacity)
        {
            var petal = new Ellipse { Width = size, Height = size * 0.62, Fill = ink(opacity), RenderTransformOrigin = new(0, 0.5),
                RenderTransform = new RotateTransform { Angle = angle } };
            Canvas.SetLeft(petal, x);
            Canvas.SetTop(petal, y - size * 0.31);
            scene.Children.Add(petal);
        }
        for (var flower = 0; flower < 130; flower++)
        {
            // More flowers near the edge, fewer higher up.
            var (x, rise, size, turn) = (next(0, SceneWidth), next(0, 1), next(16, 38), next(0, 72));
            var y = SceneHeight - 6 - 230 * rise * rise;
            for (var petal = 0; petal < 5; petal++) Petal(x, y, size, turn + petal * 72, 0.24);
            AddCircle(scene, x, y, size * 0.32, null, ink(0.40));
        }
        for (var petal = 0; petal < 150; petal++) Petal(next(0, SceneWidth), next(0, SceneHeight - 200), next(9, 18), next(0, 360), next(0.14, 0.30));
        AddCircle(halo, HaloSize / 2, HaloSize / 2, 390, null, ink(0.09));
    }

    // Facets: a calm mesh of cut planes.
    private static void SceneFacets(Canvas scene, Canvas halo, SceneInk ink)
    {
        const int columns = 24, rows = 6;
        const double cell = SceneWidth / columns;
        var next = Scatter(59);
        var points = new (double X, double Y)[columns + 1, rows + 1];
        for (var column = 0; column <= columns; column++)
            for (var row = 0; row <= rows; row++)
                points[column, row] = (column * cell + (column % columns == 0 ? 0 : next(-46, 46)),
                    SceneHeight - row * SceneHeight / rows + (row % rows == 0 ? 0 : next(-46, 46)));
        for (var column = 0; column < columns; column++)
            for (var row = 0; row < rows; row++)
            {
                var (a, b, c, d) = (points[column, row], points[column + 1, row], points[column + 1, row + 1], points[column, row + 1]);
                foreach (var plane in (column + row) % 2 == 0 ? new[] { new[] { a, b, c }, [a, c, d] } : [[a, b, d], [b, c, d]])
                {
                    // Stronger towards the lower edge, like the other scenes.
                    var shape = new Polygon { Fill = ink(next(0.03, 0.24) * (1.15 - row / (double)rows)), Stroke = ink(0.07), StrokeThickness = 1 };
                    foreach (var (x, y) in plane) shape.Points.Add(new(x, y));
                    scene.Children.Add(shape);
                }
            }
    }
}
