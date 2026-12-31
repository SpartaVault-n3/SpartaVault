using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// D-095-07: advise, never block, when a vault and its key file are with the same storage provider.
public sealed partial class MainWindow
{
    /// <summary>An InfoBar that follows the folder (or WebDAV address) and key file chosen on a create or import screen.</summary>
    private (InfoBar Bar, Action Refresh) KeySeparationBar(Func<string> folder, Func<string?> keyFile, Func<string?>? endpoint,
        params TextBlock[] triggers)
    {
        var bar = new InfoBar { IsClosable = false, IsOpen = false };
        void Refresh()
        {
            if (keyFile() is not { } key) { bar.IsOpen = false; return; }
            var advice = KeyFileSeparation.Assess(Path.Combine(folder(), "vault.kdbx"), endpoint?.Invoke(), key);
            bar.IsOpen = advice.Level != KeySeparation.Separate;
            bar.Severity = advice.Level == KeySeparation.SameAccount ? InfoBarSeverity.Warning : InfoBarSeverity.Informational;
            bar.Title = advice.Title;
            bar.Message = advice.Message;
        }
        foreach (var trigger in triggers) trigger.RegisterPropertyChangedCallback(TextBlock.TextProperty, (_, _) => Refresh());
        Refresh();
        return (bar, Refresh);
    }

    /// <summary>After an unlock with a key file. A remembered vault records the user's choice, so the advice is not repeated.</summary>
    private async Task AdviseKeySeparation(VaultProfile? saved, string vaultPath, string? keyFile)
    {
        if (keyFile is null || lockRequested || closing) return;
        KeySeparationAdvice advice;
        try { advice = KeyFileSeparation.Assess(saved?.Endpoint is null ? vaultPath : saved.VaultPath, saved?.Endpoint, keyFile); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException) { return; }
        if (advice.Level == KeySeparation.Separate || saved?.KeySeparationAcknowledged == advice.Fingerprint) return;
        var content = Panel();
        content.Children.Add(new InfoBar
        {
            IsOpen = true, IsClosable = false, Title = advice.Title, Message = advice.Message,
            Severity = advice.Level == KeySeparation.SameAccount ? InfoBarSeverity.Warning : InfoBarSeverity.Informational
        });
        content.Children.Add(SupportingText("To move the key file, copy it to the new place, unlock with the copy and then delete the original. " +
            "The key file's contents do not change."));
        if (saved is null)
        {
            await Show("Key file location", content, close: "OK");
            return;
        }
        if (await Show("Key file location", content, "Keep as is", close: "Remind me next time") != ContentDialogResult.Primary || lockRequested)
            return;
        var current = profileStore.List().SingleOrDefault(item => item.Id == saved.Id);
        if (current is null) return;
        var updated = profileStore.Save(current with { KeySeparationAcknowledged = advice.Fingerprint });
        if (profile?.Id == updated.Id) profile = updated;
    }
}
