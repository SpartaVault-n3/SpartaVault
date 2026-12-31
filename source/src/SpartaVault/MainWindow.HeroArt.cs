using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace SpartaVault;

// The first-impression artwork: Sparta's shield, in the app's teal, over a soft glow with orbit rings and sparkles. Drawn as
// vector shapes (no image files), in colours that read on both the light and the dark theme. The locked home screen shows the
// shield with a keyhole; Create Vault shows it with a plus; an unlocked vault with no entry selected shows a check mark.
public sealed partial class MainWindow
{
    /// <summary>The symbol on the shield: keyhole, plus or check mark.</summary>
    private enum HeroKind { Locked, Create, Unlocked }

    /// <param name="colors">The shield's colours from dark to light; the app's teal when absent.</param>
    private static FrameworkElement HeroArt(HeroKind kind, double width, Windows.UI.Color[]? colors = null)
    {
        var emblem = kind == HeroKind.Unlocked
            ? """
              <Path Data="M98,100 L113,115 L143,83" Stroke="#F2FAFA" StrokeThickness="12" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
              """
            : kind == HeroKind.Locked
            ? """
              <Ellipse Canvas.Left="108" Canvas.Top="78" Width="24" Height="24" Fill="#F2FAFA"/>
              <Path Data="M114,96 L126,96 L130,126 Q120,130 110,126 Z" Fill="#F2FAFA"/>
              """
            : """
              <Path Data="M115,76 Q115,72 119,72 L121,72 Q125,72 125,76 L125,94 L143,94 Q147,94 147,98 L147,100 Q147,104 143,104 L125,104 L125,122 Q125,126 121,126 L119,126 Q115,126 115,122 L115,104 L97,104 Q93,104 93,100 L93,98 Q93,94 97,94 L115,94 Z" Fill="#F2FAFA"/>
              """;
        var xaml = $$"""
            <Viewbox xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Stretch="Uniform">
              <Canvas Width="240" Height="200">
                <Ellipse Canvas.Left="10" Canvas.Top="-10" Width="220" Height="220">
                  <Ellipse.Fill>
                    <RadialGradientBrush>
                      <GradientStop Color="#552BB3B1" Offset="0"/>
                      <GradientStop Color="#222BB3B1" Offset="0.55"/>
                      <GradientStop Color="#002BB3B1" Offset="1"/>
                    </RadialGradientBrush>
                  </Ellipse.Fill>
                </Ellipse>
                <Ellipse Canvas.Left="20" Canvas.Top="0" Width="200" Height="200" Stroke="#662BB3B1" StrokeThickness="1.2" StrokeDashArray="2 5"/>
                <Ellipse Canvas.Left="42" Canvas.Top="22" Width="156" Height="156" Stroke="#332BB3B1" StrokeThickness="1"/>
                <Ellipse Canvas.Left="197" Canvas.Top="38" Width="9" Height="9" Fill="#2BB3B1"/>
                <Ellipse Canvas.Left="29" Canvas.Top="146" Width="9" Height="9" Fill="#1E7F86"/>
                <Ellipse Canvas.Left="33" Canvas.Top="38" Width="10" Height="10" Stroke="#2BB3B1" StrokeThickness="1.5"/>
                <Ellipse Canvas.Left="209" Canvas.Top="130" Width="7" Height="7" Fill="#E8A300" Opacity="0.85"/>
                <Path Data="M184,16 L186,22 L192,24 L186,26 L184,32 L182,26 L176,24 L182,22 Z" Fill="#2BB3B1" Opacity="0.8"/>
                <Path Data="M52,96 L53.5,100.5 L58,102 L53.5,103.5 L52,108 L50.5,103.5 L46,102 L50.5,100.5 Z" Fill="#2BB3B1" Opacity="0.6"/>
                <Path Data="M200,168 L201.2,171.8 L205,173 L201.2,174.2 L200,178 L198.8,174.2 L195,173 L198.8,171.8 Z" Fill="#2BB3B1" Opacity="0.5"/>
                <Ellipse Canvas.Left="78" Canvas.Top="170" Width="84" Height="10" Fill="#22000000"/>
                <Path Data="M120,32 C140,43 160,47 177,47 C177,104 163,145 120,170 C77,145 63,104 63,47 C80,47 100,43 120,32 Z">
                  <Path.Fill>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
                      <GradientStop Color="#3CC2C0" Offset="0"/>
                      <GradientStop Color="#1E8A91" Offset="0.45"/>
                      <GradientStop Color="#0E4A5C" Offset="1"/>
                    </LinearGradientBrush>
                  </Path.Fill>
                </Path>
                <Path Data="M120,32 C100,43 80,47 63,47 C63,104 77,145 120,170 Z" Fill="#1FFFFFFF"/>
                <Path Data="M120,45 C137,54 153,58 166,58 C165,105 152,138 120,158 C88,138 75,105 74,58 C87,58 103,54 120,45 Z"
                      Stroke="#59FFFFFF" StrokeThickness="1.5"/>
                {{emblem}}
              </Canvas>
            </Viewbox>
            """;
        if (colors is [var deep, var middle, var light])
            foreach (var (teal, color) in new[] { ("2BB3B1", light), ("1E7F86", middle), ("3CC2C0", light), ("1E8A91", middle), ("0E4A5C", deep) })
                xaml = xaml.Replace(teal, $"{color.R:X2}{color.G:X2}{color.B:X2}", StringComparison.Ordinal);
        var art = (FrameworkElement)Microsoft.UI.Xaml.Markup.XamlReader.Load(xaml);
        art.Width = width;
        art.Height = width * 200 / 240;
        art.IsHitTestVisible = false;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetAccessibilityView(art, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        return art;
    }

    /// <summary>The Create Vault welcome band: the shield with a plus beside a short promise of what the wizard does.</summary>
    private static FrameworkElement CreateVaultBanner()
    {
        var grid = new Grid { ColumnSpacing = 18 };
        grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new());
        var text = new StackPanel { Spacing = 4, VerticalAlignment = VerticalAlignment.Center, Children =
        {
            new TextBlock { Text = "Your secrets, encrypted before they leave this device", Style = SpartaStyle("SpartaSectionTitle") },
            SupportingText("Name the vault, choose where it lives, protect it with a master password and a key file, then pick its " +
                "encryption. Only you hold the keys.")
        } };
        Grid.SetColumn(text, 1);
        grid.Children.Add(HeroArt(HeroKind.Create, 120));
        grid.Children.Add(text);
        return new Border { Style = SpartaStyle("SpartaCard"), Child = grid };
    }
}
