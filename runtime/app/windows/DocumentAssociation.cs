using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace LocalMaxxing.Runtime;

/// <summary>
/// Current-user .lmxapp association (HKCU), matching register-generated-app.ps1.
/// </summary>
internal static class DocumentAssociation
{
    internal const string ProgId = "LocalMaxxing.GeneratedApp.1";
    internal const string Extension = ".lmxapp";
    internal const string MimeType = "application/vnd.localmaxxing.generated-app+zip";
    internal const string ApplicationDisplayName = "LocalMaxxing Application";

    private const uint ShcneAssocchanged = 0x08000000;
    private const uint ShcnfIdlist = 0x0000;

    [DllImport("shell32.dll")]
    private static extern void SHChangeNotify(uint eventId, uint flags, IntPtr item1, IntPtr item2);

    internal sealed record Status(
        string ConsumerPath,
        string? OpenCommand,
        string? ProgIdOwner,
        bool MatchesConsumer,
        bool ExtensionOwned);

    internal static Status Inspect(string? executablePath = null)
    {
        var consumer = ResolveHostPath(executablePath);
        string? owner = null;
        string? openCommand = null;
        try
        {
            using var extension = Registry.CurrentUser.OpenSubKey(@"Software\Classes\" + Extension);
            owner = extension?.GetValue("") as string;
        }
        catch
        {
            // Treat missing or unreadable keys as unregistered.
        }
        try
        {
            using var command = Registry.CurrentUser.OpenSubKey(
                $@"Software\Classes\{ProgId}\shell\open\command");
            openCommand = command?.GetValue("") as string;
        }
        catch
        {
        }
        var expected = QuoteCommand(consumer);
        var matches = string.Equals(openCommand, expected, StringComparison.OrdinalIgnoreCase)
            && string.Equals(owner, ProgId, StringComparison.Ordinal);
        return new Status(
            consumer,
            openCommand,
            owner,
            matches,
            string.Equals(owner, ProgId, StringComparison.Ordinal));
    }

    internal static Status Register(string? executablePath = null)
    {
        var consumer = ResolveHostPath(executablePath);
        var hostName = Path.GetFileName(consumer);
        if (!IsAllowedHostName(hostName))
        {
            throw new RuntimeHostException("runtime_host_required", "executable");
        }
        using (var extension = Registry.CurrentUser.CreateSubKey(@"Software\Classes\" + Extension))
        {
            extension.SetValue("", ProgId);
            extension.SetValue("Content Type", MimeType);
        }
        using (var progId = Registry.CurrentUser.CreateSubKey(@"Software\Classes\" + ProgId))
        {
            progId.SetValue("", ApplicationDisplayName);
            using (var icon = progId.CreateSubKey("DefaultIcon"))
            {
                icon.SetValue("", $"\"{consumer}\",0");
            }
            using (var shell = progId.CreateSubKey("shell"))
            {
                shell.SetValue("", "open");
                using var open = shell.CreateSubKey("open");
                open.SetValue("", "Open");
                using var command = open.CreateSubKey("command");
                command.SetValue("", QuoteCommand(consumer));
            }
        }
        using (var appPaths = Registry.CurrentUser.CreateSubKey(
                   $@"Software\Microsoft\Windows\CurrentVersion\App Paths\{hostName}"))
        {
            appPaths.SetValue("", consumer);
            appPaths.SetValue("Path", Path.GetDirectoryName(consumer) ?? "");
        }
        using (var registered = Registry.CurrentUser.CreateSubKey(@"Software\RegisteredApplications"))
        {
            registered.SetValue("LocalMaxxing Runtime", @"Software\LocalMaxxing\Capabilities");
        }
        using (var capabilities = Registry.CurrentUser.CreateSubKey(@"Software\LocalMaxxing\Capabilities"))
        {
            capabilities.SetValue("ApplicationName", "LocalMaxxing Runtime");
            capabilities.SetValue(
                "ApplicationDescription",
                "Open LocalMaxxing .lmxapp applications");
            using var associations = capabilities.CreateSubKey("FileAssociations");
            associations.SetValue(Extension, ProgId);
        }
        NotifyShell();
        return Inspect(consumer);
    }

    internal static Status Unregister()
    {
        try
        {
            using var extension = Registry.CurrentUser.OpenSubKey(@"Software\Classes\" + Extension, writable: true);
            if (extension is not null
                && string.Equals(extension.GetValue("") as string, ProgId, StringComparison.Ordinal))
            {
                extension.SetValue("", "");
                try { extension.DeleteValue("Content Type", throwOnMissingValue: false); } catch { }
            }
        }
        catch
        {
        }
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\Classes\" + ProgId, throwOnMissingSubKey: false);
        }
        catch
        {
        }
        foreach (var hostName in new[] { "LocalMaxxingRuntime.exe", "LocalMaxxingGeneratedApp.exe" })
        {
            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(
                    $@"Software\Microsoft\Windows\CurrentVersion\App Paths\{hostName}",
                    throwOnMissingSubKey: false);
            }
            catch
            {
            }
        }
        try
        {
            using var registered = Registry.CurrentUser.OpenSubKey(@"Software\RegisteredApplications", writable: true);
            registered?.DeleteValue("LocalMaxxing Runtime", throwOnMissingValue: false);
        }
        catch
        {
        }
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\LocalMaxxing", throwOnMissingSubKey: false);
        }
        catch
        {
        }
        NotifyShell();
        return Inspect();
    }

    internal static string StatusJson(string? executablePath = null, int repairStatus = 0)
    {
        var status = Inspect(executablePath);
        var payload = new Dictionary<string, object?>
        {
            ["version"] = 1,
            ["consumer"] = status.ConsumerPath,
            ["prog_id"] = ProgId,
            ["extension"] = Extension,
            ["open_command"] = status.OpenCommand ?? "",
            ["prog_id_owner"] = status.ProgIdOwner ?? "",
            ["matches_consumer"] = status.MatchesConsumer,
            ["extension_owned"] = status.ExtensionOwned,
            ["repair_status"] = repairStatus,
        };
        return System.Text.Json.JsonSerializer.Serialize(payload);
    }

    private static string ResolveHostPath(string? executablePath)
    {
        var selected = string.IsNullOrWhiteSpace(executablePath)
            ? Application.ExecutablePath
            : executablePath;
        if (selected.Contains('"') || selected.IndexOf('\0') >= 0)
        {
            throw new RuntimeHostException("runtime_host_path_invalid", "executable");
        }
        var full = Path.GetFullPath(selected);
        if (!File.Exists(full))
        {
            throw new RuntimeHostException("runtime_host_missing", "executable");
        }
        return full;
    }

    private static bool IsAllowedHostName(string hostName) =>
        string.Equals(hostName, "LocalMaxxingRuntime.exe", StringComparison.OrdinalIgnoreCase)
        || string.Equals(hostName, "LocalMaxxingGeneratedApp.exe", StringComparison.OrdinalIgnoreCase);

    private static string QuoteCommand(string executablePath) =>
        $"\"{executablePath}\" \"%1\"";

    private static void NotifyShell() =>
        SHChangeNotify(ShcneAssocchanged, ShcnfIdlist, IntPtr.Zero, IntPtr.Zero);
}
