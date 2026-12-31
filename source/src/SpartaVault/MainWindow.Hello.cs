using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: 1.1 D1 Windows Hello unlock (per vault, optional, off by default).
public sealed partial class MainWindow
{
    private readonly HelloUnlock hello = HelloUnlock.ForApp(new WindowsHelloKeys());

    private const string HelloExplanation =
        "Windows Hello (PIN, face or fingerprint, as this computer supports) can unlock this vault on this computer, for this " +
        "Windows user only. Sparta keeps the vault's key encrypted with a key held in this computer's TPM, which Windows Hello " +
        "releases only after verifying you. Your master password and key file are not stored. Later unlocks then do not need " +
        "the key file, so this reduces the separation the key file gives. The master password and key file always still " +
        "unlock the vault, and are needed again if the password or key file changes, Windows Hello is reset, or the TPM is cleared.";

    /// <summary>Vault Settings > Authentication: the Windows Hello controls for this vault.</summary>
    private FrameworkElement[] HelloSettings(VaultProfile stored, Action<Func<Task>> then)
    {
        var status = hello.Status(stored.Id);
        var open = model.IsUnlocked && profile?.Id == stored.Id && model.CanEditVault;
        var turnOn = IconAction(status.Enrolled ? "Set up again" : "Turn on Windows Hello", "\uEB68");
        turnOn.IsEnabled = open;
        ToolTipService.SetToolTip(turnOn, open ? "Confirm the master password and key file, then Windows Hello" : "Unlock this vault to turn on Windows Hello");
        turnOn.Click += (_, _) => then(() => { RunWhenIdle(() => EnableHello(stored), execute: false); return Task.CompletedTask; });
        var turnOff = IconAction(status.RevocationPending ? "Retry turning off" : "Turn off", "\uE711");
        turnOff.IsEnabled = status.Enrolled || status.RevocationPending;
        turnOn.IsEnabled &= !status.RevocationPending;
        turnOff.Click += (_, _) => then(() => DisableHello(stored));
        return
        [
            Subheading("Windows Hello"),
            SupportingText(status.Enrolled
                ? $"On for this vault on this computer since {status.Since!.Value.ToLocalTime():g}."
                : status.RevocationPending
                    ? "Turning off is not finished: Windows Hello can no longer unlock this vault, but Sparta could not yet confirm " +
                      "that Windows deleted its Windows Hello key. Retry to finish."
                    : "Off. The vault unlocks with its master password and key file."),
            new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Informational, Title = "What Windows Hello unlock changes",
                Message = HelloExplanation },
            ActionRow(turnOn, turnOff)
        ];
    }

    private async Task EnableHello(VaultProfile stored)
    {
        if (lockRequested || profile?.Id != stored.Id || !model.IsUnlocked) return;
        if (!await hello.Provider.IsAvailableAsync())
        {
            await Show("Windows Hello not available", "Set up Windows Hello (a PIN, face or fingerprint) in Windows Settings > Accounts > " +
                "Sign-in options, then try again. It is not available in a remote desktop session.");
            return;
        }
        if (await Show("Turn on Windows Hello unlock?", HelloExplanation + " To turn it on, confirm the master password and key file " +
            "of this vault. Windows Hello then asks you twice.", "Continue") != ContentDialogResult.Primary || lockRequested) return;
        var needsKey = stored.UsesKeyFile || stored.KeyFilePath is not null;
        // Full credentials: the original key file is required even when a protected key copy is enrolled.
        var result = await VaultCredentials(stored.KeyFilePath, stored.Name, "Confirm to turn on Windows Hello",
            managed: new(false, needsKey, stored.UsesMasterPassword), requiresKey: needsKey,
            authenticate: (password, original, usePassword, _, _, token) =>
                hello.EnrollAsync(model.Session, stored, password, original, usePassword, null, false, token));
        if (result is null || lockRequested) return;
        model.Report("Windows Hello unlock on", "Next time, unlock this vault with Windows Hello. The master password and key file still work.",
            InfoBarSeverity.Success);
    }

    private async Task DisableHello(VaultProfile stored)
    {
        // Success is reported only after Windows confirms the key no longer exists.
        if (await RevokeHello(stored.Id))
            model.Report("Windows Hello unlock off", "This vault unlocks with its master password and key file. Its Windows Hello key was deleted.",
                InfoBarSeverity.Success);
    }

    /// <summary>Revokes and reports any unconfirmed deletion; true only when deletion of the key was confirmed.</summary>
    private async Task<bool> RevokeHello(Guid id)
    {
        try
        {
            await hello.RevokeAsync(id);
            return true;
        }
        catch (VaultOperationException error) when (error.Code == "hello_revocation_pending")
        {
            model.Report("Windows Hello key not yet deleted", error.Message, InfoBarSeverity.Warning);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            model.Report("Windows Hello unlock not turned off", "Sparta could not update its Windows Hello data (" + error.Message +
                "). Try again in Vault Settings > Authentication.", InfoBarSeverity.Error);
        }
        return false;
    }

    /// <summary>Retries deletions of Hello keys that were not confirmed. At startup only failures are reported.</summary>
    private async Task RetryHelloRevocations(bool reportOnlyFailures)
    {
        IReadOnlyList<Guid> remaining;
        try { remaining = await hello.RetryPendingRevocationsAsync(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { remaining = hello.PendingRevocations(); }
        if (remaining.Count > 0)
            model.Report("Windows Hello key not yet deleted", $"Sparta could not yet confirm that Windows deleted the Windows Hello key of " +
                $"{remaining.Count} vault(s). Windows Hello cannot unlock them. Sparta retries at each start; you can also retry in Vault Settings > Authentication.",
                InfoBarSeverity.Warning);
        else if (!reportOnlyFailures)
            model.Report("Windows Hello keys deleted", "Windows confirmed the deletion.", InfoBarSeverity.Success);
    }

    /// <summary>
    /// The unlock offer: when Windows Hello is on for this vault, ask it first. Returns false to continue with the normal
    /// credentials screen (cancelled, unavailable or turned off), after telling the user why when it is not a cancel.
    /// </summary>
    private async Task<bool> TryHelloUnlock(VaultProfile selected, SessionRestrictions restrictions)
    {
        if (!hello.Status(selected.Id).Enrolled) return false;
        VaultSummary? opened;
        try
        {
            opened = await Opening(stop => hello.UnlockAsync(model.Session, profileStore, selected, stop, () => { if (!stop.IsCancellationRequested) SetOpeningStage(OpeningMessage); }, restrictions),
                shutdown.Token, HelloMessage);
        }
        catch (VaultOperationException error) when (error.Code is not "opening_cancelled")
        {
            model.Report(error.Code is "hello_unavailable" ? "Windows Hello not available" : "Windows Hello unlock turned off", error.Message,
                InfoBarSeverity.Warning);
            return false;
        }
        if (opened is null) return false;
        if (lockRequested)
        {
            await RequestLock();
            return true;
        }
        var latest = profileStore.List().SingleOrDefault(item => item.Id == selected.Id) ?? selected;
        await ShowOpenedVault(opened, latest, restrictions.LocalOnly);
        return true;
    }

    /// <summary>After the master password or key file changes, the wrapped key no longer opens the vault: turn Hello off.</summary>
    private async Task RevokeHelloAfterCredentialChange(Guid id)
    {
        if (!hello.Status(id).Enrolled && !hello.Status(id).RevocationPending) return;
        var confirmed = await RevokeHello(id);
        if (!lockRequested)
            await Show("Windows Hello unlock turned off", "The master password or key file changed, so Windows Hello unlock was turned " +
                "off for this vault on this computer." + (confirmed ? "" : " Sparta could not yet confirm that Windows deleted the " +
                "Windows Hello key and will retry.") + " Turn it on again in Vault Settings > Authentication.");
    }
}
