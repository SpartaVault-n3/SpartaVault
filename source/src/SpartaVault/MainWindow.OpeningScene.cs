using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace SpartaVault;

// MainWindow, part (1.2.0 WP1): how the opening screen looks. It continues the locked screen: the same background, shield and
// colours, with a soft light (or shadow) behind the text so that it stays readable on every background. Drawing only; when it is
// shown, what it waits for and what Cancel does is in MainWindow.Opening.cs.
public sealed partial class MainWindow
{
    private static readonly Color[] BrandColors = [Hex("0E4A5C"), Hex("1E7F86"), Hex("3CC2C0")];

    /// <summary>Draws the opening screen for the chosen background and theme. Called with the locked screen's own scene, before any opening.</summary>
    private void ApplyOpeningScene(int choice, bool highContrast)
    {
        var dark = Shell.ActualTheme == ElementTheme.Dark;
        var colors = choice == 0 ? BrandColors : SceneColors(choice);
        OpeningScene.Children.Clear();
        OpeningScene.Background = null;
        OpeningVeil.Background = null;
        OpeningHalo.Children.Clear();
        OpeningShield.Children.Clear();
        OpeningShield.Children.Add(HeroArt(HeroKind.Locked, OpeningShield.Width, choice == 0 ? null : colors));
        OpeningCancel.ClearValue(Control.BorderBrushProperty);
        OpeningProgress.ClearValue(Control.ForegroundProperty);
        OpeningProgress.ClearValue(Control.BackgroundProperty);
        if (highContrast) return;

        var accent = dark ? Blend(colors[2], Hex("FFFFFF"), 0.12) : colors[1];
        var glide = new LinearGradientBrush { StartPoint = new(0, 0), EndPoint = new(1, 0) };
        foreach (var (offset, alpha) in new[] { (0.0, 0), (0.35, 255), (0.65, 255), (1.0, 0) })
            glide.GradientStops.Add(new GradientStop { Offset = offset, Color = Color.FromArgb((byte)alpha, accent.R, accent.G, accent.B) });
        OpeningProgress.Foreground = glide;
        OpeningProgress.Background = new SolidColorBrush(Color.FromArgb(dark ? (byte)0x40 : (byte)0x33, accent.R, accent.G, accent.B));
        OpeningCancel.BorderBrush = new SolidColorBrush(Color.FromArgb(0x99, accent.R, accent.G, accent.B));
        if (choice != 0)
        {
            var (sky, scene, halo) = SceneFor(choice, dark);
            OpeningScene.Background = sky;
            OpeningScene.Children.Add(scene);
            // Behind the shield, wherever the text below it moves the shield to.
            Canvas.SetLeft(halo, -HaloSize / 2);
            Canvas.SetTop(halo, -HaloSize / 2);
            OpeningHalo.Children.Add(halo);
        }
        if (choice != 0)
        {
            var ground = dark ? Hex("111318") : Hex("FFFFFF");
            Color Veil(int alpha) => Color.FromArgb((byte)alpha, ground.R, ground.G, ground.B);
            var glow = new RadialGradientBrush { Center = new(0.5, 0.5), GradientOrigin = new(0.5, 0.5), RadiusX = 0.55, RadiusY = 0.75 };
            foreach (var (offset, alpha) in new[] { (0.0, 0xB4), (0.5, 0x78), (1.0, 0x00) }) glow.GradientStops.Add(new() { Offset = offset, Color = Veil(alpha) });
            // An even shade on the dark scenes: a round one would show rings there.
            OpeningVeil.Background = dark ? new SolidColorBrush(Veil(0x40)) : glow;
        }
        PlaceOpeningScene(OpeningPanel.ActualWidth, OpeningPanel.ActualHeight);
    }

    private void ArrangeOpeningScene(object sender, SizeChangedEventArgs args) => PlaceOpeningScene(args.NewSize.Width, args.NewSize.Height);

    /// <summary>The ground stays on the lower edge, as on the locked screen. A low window gets a smaller shield.</summary>
    private void PlaceOpeningScene(double width, double height)
    {
        if (width <= 0 || height <= 0) return;
        OpeningShield.Height = Math.Clamp(height - 340, 92, 200);
        OpeningShield.Width = OpeningShield.Height * 1.2;
        // The circle, wreath or rings behind the shield end above the text.
        var haloScale = OpeningShield.Height * 0.0031;
        OpeningHalo.RenderTransform = new ScaleTransform { ScaleX = haloScale, ScaleY = haloScale };
        if (OpeningShield.Children is [FrameworkElement art]) (art.Width, art.Height) = (OpeningShield.Width, OpeningShield.Height);
        OpeningContent.MinHeight = height;
        OpeningScene.Clip = new RectangleGeometry { Rect = new(0, 0, width, height) };
        if (OpeningScene.Children is not [Canvas scene]) return;
        Canvas.SetLeft(scene, (width - SceneWidth) / 2);
        Canvas.SetTop(scene, height - SceneHeight);
    }

    /// <summary>The line under the stage. It says what happens now and promises nothing about the result.</summary>
    private static string OpeningDetail(string stage) => stage switch
    {
        CancellingMessage => "Finishing the current step safely.",
        HelloMessage => "Confirm it’s you in the Windows Security window.",
        _ when stage.StartsWith("Downloading", StringComparison.Ordinal) => "Receiving your encrypted vault file.",
        _ => "Securely unlocking your encrypted vault."
    };
}
