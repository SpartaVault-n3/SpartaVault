using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// 1.2.0 WP5: the pictures of the user guide (tests/New-ManualScreens120.ps1, --manual-screens <folder>). Only the application's own
// content is drawn, never the desktop, with an invented vault and invented folders. Part of the packaged checks; not reachable in use.
public sealed partial class MainWindow
{
    private async Task<int> MakeManualScreens120(string target, string folder, string log)
    {
        const string password = "Synthetic manual password 1!";
        var path = Path.Combine(folder, "Home.kdbx");
        Guid shop;
        await using (var session = new VaultSession())
        {
            var created = await session.CreateAsync(path, "Home", password);
            var ids = new Dictionary<string, Guid>();
            foreach (var name in new[] { "Banking", "Shopping", "Travel", "Work" }) ids[name] = await session.CreateGroupAsync(created.RootGroup, name);
            Task<Guid> Add(string group, string title, string user, string site, string secret, string tags = "", string notes = "") =>
                session.UpdateEntryAsync(new(null, ids[group], title, user, site, notes, secret, tags));
            await Add("Banking", "Example Bank", "alex.example", "https://bank.example.com", "vK7#pQ2m!Lx9tR4w", "money");
            await Add("Banking", "Example Card", "alex@example.com", "https://card.example.com", "summer2024", "money");
            shop = await Add("Shopping", "Example Shop", "alex@example.com", "https://shop.example.com", "T4!nebula-Falcon-82", "Favorite;family",
                "Order number and delivery notes can go here.");
            await session.UpdateEntryAsync(new(shop, ids["Shopping"], "Example Shop", "alex@example.com", "https://shop.example.com",
                "Order number and delivery notes can go here.", null, "Favorite;family",
                CustomFieldChanges: [new("otp", true, "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example")]));
            await Add("Shopping", "Example Books", "alex@example.com", "https://books.example.com", "summer2024");
            await Add("Travel", "Example Air", "alex.example", "https://air.example.com", "Qz8&harbor-Mint-19", "family;trips");
            await Add("Travel", "Example Rail", "alex@example.com", "https://rail.example.com", "9wR$copper-Tide-55", "trips");
            await Add("Work", "Example Mail", "alex@work.example.com", "https://mail.example.com", "mV3?lantern-Oak-71", "Favorite");
            await session.SaveAsync();
        }
        var profile = profileStore.Save(new(Guid.NewGuid(), "Home", path, null, null));
        Directory.CreateDirectory(target);
        await ResizeWorkspaceForCheck(1180);
        Shell.RequestedTheme = ElementTheme.Light;
        var taken = 0;
        async Task Picture(string name)
        {
            // Folder names of this computer never appear: each text that has one shows an invented folder instead.
            var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            foreach (var text in VisibleElements(activeDialog as DependencyObject ?? Shell).OfType<TextBlock>())
            {
                var shown = text.Text.Replace(folder, @"C:\Vaults", StringComparison.OrdinalIgnoreCase);
                if (shown.Contains(user, StringComparison.OrdinalIgnoreCase)) shown = shown.Replace(user, @"C:\Users\Alex", StringComparison.OrdinalIgnoreCase);
                if (shown != text.Text) text.Text = shown;
            }
            Shell.UpdateLayout();
            await Task.Delay(500);
            await CaptureWorkspace(Path.Combine(target, name + ".png"));
            taken++;
        }
        async Task Screen(Func<Task> action, string name)
        {
            var run = Execute(action);
            await WaitFor(() => currentScreen is not null || run.IsCompleted, name);
            if (currentScreen is null) throw new InvalidOperationException("No screen for " + name);
            await Task.Delay(300);
            await Picture(name);
            CompleteScreen(ContentDialogResult.None);
            await run;
        }

        await RefreshWorkspace();
        await Task.Delay(400);
        await Picture("01-vault-locked");
        preferences = preferences with { WelcomeSeen = null };
        await Screen(ShowWelcomeOnce, "13-welcome");
        var about = Execute(ShowAbout);
        await WaitFor(() => activeDialog is not null, "About");
        await Task.Delay(400);
        await Picture("14-about");
        activeDialog!.Hide();
        await about;
        await Screen(CreateVaultScreen, "02-new-vault");
        var opening = Execute(() => UnlockProfile(profile));
        await WaitFor(() => currentScreen is not null && VisibleElements(ScreenHost).OfType<PasswordBox>().Any(), "unlock screen");
        await Picture("03-unlock");
        VisibleElements(ScreenHost).OfType<PasswordBox>().First().Password = password;
        InvokeScreenButton("Unlock");
        await opening;
        await model.SelectEntry(shop);
        await Task.Delay(400);
        await Picture("04-workspace");
        await Execute(() => BeginEntryEditor(model.Detail));
        await Task.Delay(400);
        await Picture("05-edit-entry");
        EndEntryEditor();
        await Screen(ShowSecurityAssessment, "06-password-health");
        // One ordinary change, so that Recovery Center has a version to compare.
        await model.Session.UpdateEntryAsync(new(shop, model.Detail!.Summary.GroupId, "Example Shop", "alex@example.com", "https://shop.example.com",
            "New delivery address since March.", null, "Favorite;family"));
        await model.Session.SaveAsync();
        await RefreshWorkspace();
        await Screen(() => RecoveryWorkspace(), "07-recovery-center");
        await Screen(() => ExportCsv(CsvProfile.Extended), "08-csv-export");
        await Screen(ApplicationSettings, "09-settings");
        var generator = Execute(ShowPasswordGenerator);
        await WaitFor(() => activeDialog is not null, "generator");
        await Task.Delay(700);
        await Picture("10-generator");
        activeDialog!.Hide();
        await generator;
        await File.AppendAllTextAsync(log, $"v120_manual_screens={taken == 12} pictures={taken}\n");
        return taken == 12 ? 0 : 1;
    }
}
