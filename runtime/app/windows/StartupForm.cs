namespace LocalMaxxing.Runtime;

/// <summary>
/// Shown when Runtime launches with no document argument.
/// Lets the user open a .lmxapp or associate/repair the file type.
/// </summary>
internal sealed class StartupForm : Form
{
    private readonly Label status;
    private readonly Button openButton;
    private readonly Button associateButton;
    private readonly Button repairButton;
    private readonly Button closeButton;
    private string? selectedArtifact;

    internal StartupForm()
    {
        Text = "LocalMaxxing Runtime";
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = true;
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = SystemFonts.MessageBoxFont;
        BackColor = SystemColors.Window;
        ClientSize = new Size(520, 420);

        try
        {
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Application;
        }
        catch
        {
            Icon = SystemIcons.Application;
        }

        var intro = new Label
        {
            AutoSize = false,
            Location = new Point(24, 20),
            Size = new Size(472, 60),
            Text = "Open a LocalMaxxing application (.lmxapp), or associate .lmxapp "
                + "files with this Runtime so double-click works in Explorer."
        };

        status = new Label
        {
            AutoSize = false,
            Location = new Point(24, 88),
            Size = new Size(472, 56),
            Text = AssociationSummary()
        };

        openButton = MakeActionButton("Open .lmxapp…");
        associateButton = MakeActionButton("Associate .lmxapp files");
        repairButton = MakeActionButton("Repair association");
        closeButton = MakeSecondaryButton("Close");
        closeButton.DialogResult = DialogResult.Cancel;

        openButton.Click += (_, _) => ChooseDocument();
        associateButton.Click += (_, _) => ApplyAssociation(repair: false);
        repairButton.Click += (_, _) => ApplyAssociation(repair: true);

        AcceptButton = openButton;
        CancelButton = closeButton;
        Controls.Add(intro);
        Controls.Add(status);
        Controls.Add(openButton);
        Controls.Add(associateButton);
        Controls.Add(repairButton);
        Controls.Add(closeButton);

        // Apply after the window is shown so Win11 theme/DPI settle first.
        Shown += (_, _) => BeginInvoke(LayoutControls);
    }

    internal string? SelectedArtifact => selectedArtifact;

    private void LayoutControls()
    {
        const int left = 24;
        const int width = 472;
        const int buttonHeight = 48;
        const int gap = 14;

        openButton.SetBounds(left, 160, width, buttonHeight);
        associateButton.SetBounds(left, openButton.Bottom + gap, width, buttonHeight);
        repairButton.SetBounds(left, associateButton.Bottom + gap, width, buttonHeight);
        closeButton.SetBounds(left + width - 120, repairButton.Bottom + 22, 120, 36);
        ClientSize = new Size(left + width + left, closeButton.Bottom + 22);
    }

    private static Button MakeActionButton(string text)
    {
        // FlatStyle avoids Win11 visual-style buttons that ignore Height.
        return new Button
        {
            Text = text,
            Size = new Size(472, 48),
            MinimumSize = new Size(472, 48),
            FlatStyle = FlatStyle.Flat,
            UseVisualStyleBackColor = false,
            BackColor = SystemColors.ControlLightLight,
            ForeColor = SystemColors.ControlText,
            TextAlign = ContentAlignment.MiddleCenter,
            Cursor = Cursors.Hand
        };
    }

    private static Button MakeSecondaryButton(string text)
    {
        return new Button
        {
            Text = text,
            Size = new Size(120, 36),
            FlatStyle = FlatStyle.Flat,
            UseVisualStyleBackColor = false,
            BackColor = SystemColors.Control,
            ForeColor = SystemColors.ControlText,
            TextAlign = ContentAlignment.MiddleCenter
        };
    }

    private void ChooseDocument()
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
        selectedArtifact = Path.GetFullPath(dialog.FileName);
        DialogResult = DialogResult.OK;
        Close();
    }

    private void ApplyAssociation(bool repair)
    {
        try
        {
            var result = DocumentAssociation.Register();
            status.Text = repair
                ? (result.MatchesConsumer
                    ? "Association repaired. Double-click .lmxapp opens this Runtime."
                    : "Repair wrote the ProgID, but Explorer still reports a mismatch.")
                : (result.MatchesConsumer
                    ? "Associated. Double-click .lmxapp opens this Runtime.\nIf you move this folder later, use Repair association."
                    : "Association write completed, but verification failed.");
        }
        catch (Exception error)
        {
            status.Text = "Association failed: " + error.Message;
        }
    }

    private static string AssociationSummary()
    {
        try
        {
            var status = DocumentAssociation.Inspect();
            if (status.MatchesConsumer)
            {
                return ".lmxapp is already associated with this Runtime.";
            }
            if (status.ExtensionOwned)
            {
                return ".lmxapp is claimed by LocalMaxxing, but the open command points elsewhere.\nUse Repair association after moving this folder.";
            }
            return ".lmxapp is not associated yet for this Windows user.";
        }
        catch
        {
            return "Could not read the current .lmxapp association.";
        }
    }
}
