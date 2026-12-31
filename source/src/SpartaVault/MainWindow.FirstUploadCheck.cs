using Microsoft.UI.Xaml.Controls;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part: packaged check of the first upload to WebDAV (build verification only).
public sealed partial class MainWindow
{
    // D-095-08 regression: a local vault connected to an empty WebDAV location is uploaded after the user agrees, and the
    // workspace is usable afterwards. (The upload once ran inside a user action, waited for that action to end and left
    // every command disabled.) D-095-09: Open from WebDAV lists the vaults in a folder.
    private async Task CheckFirstUpload(string folder, string password, Func<string, Task> capture)
    {
        var path = Path.Combine(folder, "First upload demo.kdbx");
        await using (var generator = new VaultSession())
        {
            var created = await generator.CreateAsync(path, "First upload demo", password);
            await generator.UpdateEntryAsync(new(null, created.RootGroup, "Entry to upload", "", "", "", null));
            await generator.SaveAsync();
        }
        using var server = new OpeningFixture([]) { AllowPublication = true, Missing = true };
        var beforeTransport = openingTransport;
        var saved = profileStore.Save(new(Guid.NewGuid(), "First upload demo", path,
            "https://example.test/vaults/First%20upload%20demo.kdbx", "test"), "synthetic WebDAV password");
        openingTransport = server;
        try
        {
            await OpenSavedProfile(saved, password, null, true);
            await WaitFor(() => activeDialog?.Title as string == "Upload this vault to WebDAV?", "first upload offer");
            if (server.VaultPuts != 0) throw new InvalidOperationException("The vault was uploaded before the user agreed.");
            await capture("49-first-upload-offer");
            InvokeControl(VisibleElements(activeDialog!).OfType<Button>().Single(button => ControlText(button) == "Upload"));
            var uploadWait = System.Diagnostics.Stopwatch.StartNew();
            while (!(model.StatusTitle == "Vault uploaded" && activeDialog is null && !busy && manualSynchronization is null && BackgroundSyncIdle &&
                server.VaultPuts == 1 &&
                model.SyncStatus is "All changes synchronized." or "Synchronized using optimistic publication."))
            {
                if (uploadWait.Elapsed > TimeSpan.FromSeconds(25))
                    throw new InvalidOperationException($"The first upload did not complete (dialog {activeDialog?.Title}, busy {busy}, " +
                        $"manual {manualSynchronization is not null}, background idle {BackgroundSyncIdle}, PUTs {server.VaultPuts}, " +
                        $"GETs {server.Gets}, status {model.SyncStatus}, notice {model.StatusTitle}).");
                await Task.Delay(50);
            }
            if (!model.CanEditVault || !NewEntryCommand.IsEnabled || !model.IsUnlocked)
                throw new InvalidOperationException("The workspace stayed disabled after the first upload.");
            if (Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(server.Bytes)) != await model.Session.LocalEncryptedHashAsync())
                throw new InvalidOperationException("The uploaded vault differs from the local copy.");
            await capture("50-first-upload-done");

            server.Listing = """
                <?xml version="1.0" encoding="utf-8"?>
                <d:multistatus xmlns:d="DAV:">
                  <d:response><d:href>/vaults/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
                  <d:response><d:href>/vaults/First%20upload%20demo.kdbx</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>2048</d:getcontentlength><d:getlastmodified>Fri, 11 Dec 2026 14:00:00 GMT</d:getlastmodified></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
                  <d:response><d:href>/vaults/Family.kdbx</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>90112</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
                  <d:response><d:href>/vaults/readme.txt</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
                </d:multistatus>
                """;
            var open = Execute(OpenRemote);
            await WaitFor(() => currentScreen is not null && VisibleElements(ScreenHost).OfType<TextBox>()
                .Any(box => (string?)box.Header == "WebDAV folder URL"), "Open from WebDAV");
            var boxes = VisibleElements(ScreenHost).OfType<TextBox>().ToArray();
            boxes.Single(box => (string?)box.Header == "WebDAV folder URL").Text = "https://example.test/vaults";
            boxes.Single(box => (string?)box.Header == "WebDAV username").Text = "test";
            VisibleElements(ScreenHost).OfType<PasswordBox>().Single().Password = "synthetic WebDAV password";
            InvokeScreenButton("Show vaults in this folder");
            await WaitFor(() => VisibleElements(ScreenHost).OfType<ListView>().Any(list =>
                Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(list) == "Vaults in this folder" && list.Items.Count == 2), "folder listing");
            var files = VisibleElements(ScreenHost).OfType<ListView>().Single(list =>
                Microsoft.UI.Xaml.Automation.AutomationProperties.GetName(list) == "Vaults in this folder");
            files.SelectedIndex = 1;
            Shell.UpdateLayout();
            if (server.Listings != 1 || boxes.Single(box => (string?)box.Header == "Vault file").Text != "First upload demo.kdbx")
                throw new InvalidOperationException("Selecting a listed vault did not fill in its file name.");
            await capture("28b-webdav-folder-list");
            InvokeScreenButton("Back");
            await open;
        }
        finally
        {
            openingTransport = beforeTransport;
            await RequestLock();
        }
    }
}
