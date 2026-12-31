using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Sparta.Core;

namespace SpartaVault;

// MainWindow, part (1.2.0 WP1): what the user sees while a vault opens. One panel covers every way of opening. It names the real
// stage, never a percentage, blocks a second request and offers Cancel. Core does the work on another thread and refuses to adopt
// a vault once its opening was cancelled, so a late result never unlocks anything.
public sealed partial class MainWindow
{
    private CancellationTokenSource? opening;
    private Control? openingFocus;

    /// <summary>A vault that Core has opened and the window does not show yet. Until it does, the workspace is hidden, so that it never shows
    /// the contents of the vault that was open before. If the window cannot get to it, the vault is locked (LockUnshownVault).</summary>
    private VaultSummary? openedInCore;

    private bool ShowsPreviousVault => openedInCore is not null && !ReferenceEquals(openedInCore, model.Active);

    /// <summary>Called when an action ends. An error after the opening, for example settings that cannot be saved, must not leave the window
    /// on one vault and Core on another.</summary>
    private void LockUnshownVault()
    {
        if (!ShowsPreviousVault)
        {
            openedInCore = null;
            return;
        }
        lockedNotice ??= (model.StatusTitle, model.StatusMessage);
        lockRequested = true;
    }

    /// <summary>
    /// Runs one opening with the panel shown. Cancel, a lock request or the caller's <paramref name="token"/> cancels it.
    /// A result that arrives together with a cancellation is locked again, unless the caller gives another
    /// <paramref name="discard"/>. With <paramref name="keepResult"/> it is returned, for a caller that has to finish what was
    /// already saved; a lock request locks it afterwards.
    /// </summary>
    private async Task<T> Opening<T>(Func<CancellationToken, Task<T>> open, CancellationToken token, string message = OpeningMessage,
        bool keepResult = false, Func<Task>? discard = null)
    {
        if (opening is not null)
            throw new VaultOperationException("opening_in_progress", "A vault is already being opened. Wait for it, or cancel it first.");
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token, token);
        opening = cancellation;
        ShowOpeningPanel(message);
        try
        {
            var result = await open(cancellation.Token);
            if (cancellation.IsCancellationRequested && !keepResult)
            {
                // Core had already adopted the vault when the cancellation came: lock it instead of showing it.
                await (discard ?? RequestLock)();
                cancellation.Token.ThrowIfCancellationRequested();
            }
            if (result is VaultSummary summary)
            {
                openedInCore = summary;
                if (Workspace.Visibility == Visibility.Visible) SetWorkspaceVisible(true); // Hides the previous vault, below this screen.
            }
            return result;
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested && !token.IsCancellationRequested &&
            !shutdown.IsCancellationRequested && !lockRequested)
        {
            // The user pressed Cancel: said in plain words by whoever asked for the opening.
            throw new VaultOperationException("opening_cancelled", "Opening was cancelled. No vault was opened.");
        }
        finally
        {
            opening = null;
            HideOpeningPanel();
        }
    }

    private const string OpeningMessage = "Opening your vault…", HelloMessage = "Waiting for Windows Hello…", CancellingMessage = "Cancelling…";

    private void ShowOpeningPanel(string message)
    {
        openingFocus = FocusManager.GetFocusedElement(Shell.XamlRoot) as Control;
        SetOpeningStage(message);
        OpeningCancel.IsEnabled = OpeningProgress.IsIndeterminate = true;
        OpeningPanel.Visibility = Visibility.Visible;
        // The first time, the button exists only after a layout pass.
        if (!OpeningCancel.IsLoaded) OpeningPanel.UpdateLayout();
        OpeningCancel.Focus(FocusState.Programmatic);
    }

    private void HideOpeningPanel()
    {
        OpeningPanel.Visibility = Visibility.Collapsed;
        OpeningProgress.IsIndeterminate = false;
        openingFocus?.Focus(FocusState.Programmatic);
        openingFocus = null;
    }

    private void SetOpeningStage(string message)
    {
        OpeningStage.Text = message;
        OpeningDetailText.Text = OpeningDetail(message);
        AnnounceOpening(message);
    }

    /// <summary>Tells a screen reader. Never a vault name, a path or a reason that says which credential was wrong.</summary>
    private void AnnounceOpening(string message)
    {
        openingAnnouncements?.Add(message);
        // The title is always on screen; an element that is hidden cannot notify.
        FrameworkElementAutomationPeer.CreatePeerForElement(VaultIdentity)?
            .RaiseNotificationEvent(AutomationNotificationKind.ActionCompleted, AutomationNotificationProcessing.ImportantMostRecent, message, "SpartaOpening");
    }

    private List<string>? openingAnnouncements; // Packaged checks only.

    private void CancelOpeningClicked(object sender, RoutedEventArgs args) => CancelOpening();

    private void OpeningEscape(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        CancelOpening();
        args.Handled = true;
    }

    /// <summary>Key derivation cannot be interrupted: the panel says "Cancelling…" until it ends, and its result is discarded.</summary>
    private void CancelOpening()
    {
        if (opening is not { IsCancellationRequested: false } current) return;
        SetOpeningStage(CancellingMessage);
        OpeningCancel.IsEnabled = false; // It keeps the keyboard focus (AllowFocusWhenDisabled).
        current.Cancel();
    }

    /// <summary>
    /// Building the workspace for the first time and filling it with a large vault in one go blocks the window for more than
    /// 100 ms. It is built empty, then filled, and shown when it is complete; the window answers in between.
    /// </summary>
    private async Task ShowWorkspaceInSteps()
    {
        if (currentScreen is not null || !model.IsUnlocked || Workspace.Visibility == Visibility.Visible)
        {
            await RefreshWorkspace();
            return;
        }
        Workspace.Opacity = 0;
        try
        {
            SetWorkspaceVisible(true);
            Shell.UpdateLayout();
            await LetWindowAnswer();
            if (!lockRequested) await RefreshWorkspace();
        }
        finally { Workspace.Opacity = 1; }
    }

    private Task LetWindowAnswer()
    {
        var answered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        return DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, answered.SetResult) ? answered.Task : Task.CompletedTask;
    }

    private bool openedVaultFocus;

    /// <summary>
    /// After opening, the keyboard starts at the entry list (or New Entry in an empty vault), unless the user is elsewhere.
    /// Called when the action ends, because the workspace is disabled until then.
    /// </summary>
    private void FocusOpenedVault()
    {
        if (!openedVaultFocus) return;
        openedVaultFocus = false;
        if (currentScreen is not null || activeDialog is not null || lockRequested || !model.IsUnlocked) return;
        if (FocusManager.GetFocusedElement(Shell.XamlRoot) is FrameworkElement focused && IsWithin(focused, Workspace)) return;
        if (model.Entries.Count == 0 || !EntriesList.Focus(FocusState.Programmatic)) NewEntryCommand.Focus(FocusState.Programmatic);
    }
}
