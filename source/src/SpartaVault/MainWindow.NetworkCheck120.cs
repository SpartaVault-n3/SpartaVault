using Microsoft.UI.Xaml.Controls;

namespace SpartaVault;

// 1.2.0: ordinary use for tests/Test-Network120.ps1 (--network-ux), which records the program's network connections from outside: start, opening an
// invented vault, editing, saving, reading the delivered documents, and then doing nothing with the vault open. Part of the packaged checks.
public sealed partial class MainWindow
{
    private async Task<int> NetworkCheck120(string folder, string log)
    {
        void Phase(string name) => File.AppendAllText(log, $"v120_network_phase={name} at={DateTimeOffset.UtcNow:O}\n");
        Phase("open");
        var path = await CreateOpeningFixture(folder, 50);
        var profile = profileStore.Save(new(Guid.NewGuid(), "Synthetic opening", path, null, null));
        await RefreshWorkspace();
        var opening = Execute(() => UnlockProfile(profile));
        await WaitFor(() => currentScreen is not null && VisibleElements(ScreenHost).OfType<PasswordBox>().Any(), "unlock screen");
        VisibleElements(ScreenHost).OfType<PasswordBox>().First().Password = OpeningPassword;
        InvokeScreenButton("Unlock");
        await opening;
        Phase("edit");
        var group = model.Active!.RootGroup;
        for (var index = 0; index < 5; index++)
        {
            await model.Session.UpdateEntryAsync(new(null, group, $"Synthetic edit {index}", "user@example.test", "https://edit.example.test/", "", $"Synthetic secret {index}"));
            await model.Session.SaveAsync();
            await RefreshWorkspace();
        }
        var documents = Execute(() => ShowLicenses());
        await WaitFor(() => currentScreen is not null, "documents");
        await Task.Delay(1000);
        CompleteScreen(ContentDialogResult.None);
        await documents;
        Phase("idle");
        await Task.Delay(TimeSpan.FromSeconds(45));
        var open = model.IsUnlocked;
        Phase("end");
        await File.AppendAllTextAsync(log, $"v120_network_use={open}\n");
        return open ? 0 : 1;
    }
}
