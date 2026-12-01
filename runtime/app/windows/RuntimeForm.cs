using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace LocalMaxxing.Runtime;

internal sealed class RuntimeForm : Form
{
    private static readonly TimeSpan NavigationTimeout = TimeSpan.FromSeconds(60);
    private readonly RuntimeDocumentRequest request;
    private readonly LocalMaxxingCoreClient coreClient;
    private readonly WebView2 webView;
    private readonly Label status;
    private readonly ProgressBar progress;
    private readonly CancellationTokenSource lifetime = new();
    private RuntimeActivation? activation;
    private StaticResourceIndex? staticResources;
    private CoreWebView2Environment? webEnvironment;
    private string? userDataPath;
    private bool shutdownComplete;
    private bool closeRequested;

    internal RuntimeForm(RuntimeDocumentRequest request)
    {
        this.request = request;
        coreClient = new LocalMaxxingCoreClient();
        Text = Path.GetFileNameWithoutExtension(request.CanonicalArtifactPath);
        StartPosition = FormStartPosition.CenterScreen;
        Width = 1100;
        Height = 760;
        MinimumSize = new Size(640, 480);
        FormBorderStyle = FormBorderStyle.Sizable;
        MaximizeBox = true;
        MinimizeBox = true;
        try
        {
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Application;
        }
        catch
        {
            Icon = SystemIcons.Application;
        }

        webView = new WebView2 { Dock = DockStyle.Fill, Visible = false };
        status = new Label
        {
            Dock = DockStyle.Fill,
            Text = "Preparing LocalMaxxing Runtime…",
            TextAlign = ContentAlignment.MiddleCenter,
            Font = new Font(FontFamily.GenericSansSerif, 14, FontStyle.Regular)
        };
        progress = new ProgressBar
        {
            Dock = DockStyle.Bottom,
            Height = 4,
            Style = ProgressBarStyle.Marquee,
            MarqueeAnimationSpeed = 30
        };
        Controls.Add(webView);
        Controls.Add(status);
        Controls.Add(progress);
        MainMenuStrip = BuildMenu();
        Controls.Add(MainMenuStrip);
        Shown += async (_, _) => await StartAsync();
    }

    private MenuStrip BuildMenu()
    {
        var menu = new MenuStrip();
        var file = new ToolStripMenuItem("&File");
        var associate = new ToolStripMenuItem("Associate .lmxapp files", null, (_, _) => AssociateDocuments(repair: false));
        var repair = new ToolStripMenuItem("Repair .lmxapp association", null, (_, _) => AssociateDocuments(repair: true));
        var openAnother = new ToolStripMenuItem("Open another .lmxapp…", null, (_, _) => OpenAnotherDocument());
        file.DropDownItems.Add(associate);
        file.DropDownItems.Add(repair);
        file.DropDownItems.Add(new ToolStripSeparator());
        file.DropDownItems.Add(openAnother);
        menu.Items.Add(file);
        return menu;
    }

    private void AssociateDocuments(bool repair)
    {
        try
        {
            var result = DocumentAssociation.Register();
            var message = result.MatchesConsumer
                ? (repair
                    ? "Association repaired. Double-click .lmxapp opens this Runtime."
                    : "Associated. Double-click .lmxapp opens this Runtime.\nIf you move this folder later, use Repair .lmxapp association.")
                : "Association write completed, but Explorer verification failed.";
            MessageBox.Show(
                this,
                message,
                "LocalMaxxing Runtime",
                MessageBoxButtons.OK,
                result.MatchesConsumer ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        catch (Exception error)
        {
            MessageBox.Show(
                this,
                "Association failed: " + error.Message,
                "LocalMaxxing Runtime",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    private void OpenAnotherDocument()
    {
        using var dialog = new OpenFileDialog
        {
            Title = "Open LocalMaxxing Application",
            Filter = "LocalMaxxing Application (*.lmxapp)|*.lmxapp",
            CheckFileExists = true,
            Multiselect = false
        };
        if (dialog.ShowDialog(this) != DialogResult.OK
            || string.IsNullOrWhiteSpace(dialog.FileName))
        {
            return;
        }
        try
        {
            var next = RuntimeDocumentRequest.Parse(new[] { Path.GetFullPath(dialog.FileName) });
            var child = new RuntimeForm(next);
            child.Show();
        }
        catch (RuntimeHostException error)
        {
            MessageBox.Show(
                this,
                $"Could not open that application.\n\nReason: {error.Reason}",
                "LocalMaxxing Runtime",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    private async Task StartAsync()
    {
        try
        {
            activation = await coreClient.PrepareOpenAsync(request, lifetime.Token);
            // Standalone Runtime: Studio/autopilot chrome is never attached.
            Text = activation.Name;
            MinimumSize = new Size(activation.Window.MinimumWidth, activation.Window.MinimumHeight);
            ClientSize = new Size(activation.Window.Width, activation.Window.Height);
            CenterToScreen();
            await InitializeWebViewAsync();
        }
        catch (OperationCanceledException) when (closeRequested)
        {
            // Normal close while startup is pending.
        }
        catch (RuntimeHostException error)
        {
            ShowFailure(error.Reason);
        }
        catch (WebView2RuntimeNotFoundException)
        {
            ShowFailure("webview2_runtime_unavailable");
        }
        catch
        {
            ShowFailure("webview2_host_failed");
        }
    }

    private async Task InitializeWebViewAsync()
    {
        if (activation is null)
        {
            throw new RuntimeHostException("activation_required");
        }
        var browserVersion = CoreWebView2Environment.GetAvailableBrowserVersionString();
        if (string.IsNullOrWhiteSpace(browserVersion))
        {
            throw new RuntimeHostException("webview2_runtime_unavailable");
        }
        userDataPath = CreatePrivateUserDataPath();
        var options = new CoreWebView2EnvironmentOptions("--inprivate --disable-extensions");
        webEnvironment = await CoreWebView2Environment.CreateAsync(
            browserExecutableFolder: null,
            userDataFolder: userDataPath,
            options: options);
        await webView.EnsureCoreWebView2Async(webEnvironment);
        ConfigureWebView(webView.CoreWebView2);

        staticResources = StaticResourceIndex.Create(activation);
        var entry = staticResources.EntryUri;

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        deadline.CancelAfter(NavigationTimeout);
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void NavigationCompleted(object? _, CoreWebView2NavigationCompletedEventArgs args)
        {
            if (args.IsSuccess)
            {
                ready.TrySetResult();
            }
        }
        webView.CoreWebView2.NavigationCompleted += NavigationCompleted;
        try
        {
            webView.CoreWebView2.Navigate(entry.AbsoluteUri);
            await ready.Task.WaitAsync(deadline.Token);
        }
        catch (OperationCanceledException)
        {
            throw new RuntimeHostException("webview_navigation_timeout");
        }
        finally
        {
            webView.CoreWebView2.NavigationCompleted -= NavigationCompleted;
        }
        progress.Visible = false;
        status.Visible = false;
        webView.Visible = true;
        webView.Focus();
    }

    private void ConfigureWebView(CoreWebView2 core)
    {
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.AreBrowserAcceleratorKeysEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.IsZoomControlEnabled = false;
        core.Settings.IsPinchZoomEnabled = false;
        core.Settings.IsGeneralAutofillEnabled = false;
        core.Settings.IsPasswordAutosaveEnabled = false;
        core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
        core.WebResourceRequested += (_, args) =>
        {
            if (!Uri.TryCreate(args.Request.Uri, UriKind.Absolute, out var uri))
            {
                args.Response = StaticResourceIndex.Denied(webEnvironment!, 403, "Forbidden");
                return;
            }
            if (staticResources is not null && staticResources.Owns(uri))
            {
                args.Response = staticResources.ResponseFor(uri, webEnvironment!);
                return;
            }
            args.Response = StaticResourceIndex.Denied(webEnvironment!, 403, "Forbidden");
        };
        core.NavigationStarting += (_, args) =>
        {
            if (!Uri.TryCreate(args.Uri, UriKind.Absolute, out var uri)
                || staticResources?.Owns(uri) != true)
            {
                args.Cancel = true;
            }
        };
        core.FrameNavigationStarting += (_, args) =>
        {
            if (!Uri.TryCreate(args.Uri, UriKind.Absolute, out var uri)
                || staticResources?.Owns(uri) != true)
            {
                args.Cancel = true;
            }
        };
        core.NewWindowRequested += (_, args) => args.Handled = true;
        core.DownloadStarting += (_, args) => args.Cancel = true;
        core.PermissionRequested += (_, args) => args.State = CoreWebView2PermissionState.Deny;
    }

    private void ShowFailure(string reason)
    {
        progress.Visible = false;
        webView.Visible = false;
        status.Visible = true;
        status.Text = $"Unable to open this application safely.\n\nReason: {reason}";
    }

    protected override async void OnFormClosing(FormClosingEventArgs e)
    {
        if (shutdownComplete)
        {
            base.OnFormClosing(e);
            return;
        }
        e.Cancel = true;
        if (closeRequested)
        {
            return;
        }
        closeRequested = true;
        Enabled = false;
        lifetime.Cancel();
        webView.Visible = false;
        status.Visible = true;
        status.Text = "Closing application…";
        try
        {
            if (webView.CoreWebView2 is not null)
            {
                await webView.CoreWebView2.Profile
                    .ClearBrowsingDataAsync(CoreWebView2BrowsingDataKinds.AllProfile)
                    .WaitAsync(TimeSpan.FromSeconds(5));
            }
        }
        catch
        {
            // Best-effort profile wipe before deleting the private user-data folder.
        }
        webView.Dispose();
        TryDeleteUserData();
        shutdownComplete = true;
        BeginInvoke(Close);
    }

    private static string CreatePrivateUserDataPath()
    {
        var root = PathSafety.PrivateWebView2Root();
        var session = Path.Combine(root, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(session);
        PathSafety.RequireDirectoryWithoutReparsePoints(session, "webview_data");
        return session;
    }

    private void TryDeleteUserData()
    {
        if (string.IsNullOrEmpty(userDataPath))
        {
            return;
        }
        for (var attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                if (Directory.Exists(userDataPath))
                {
                    Directory.Delete(userDataPath, recursive: true);
                }
                return;
            }
            catch
            {
                Thread.Sleep(100 * (attempt + 1));
            }
        }
    }
}
