using System.Runtime.InteropServices;
using System.Text;

namespace LocalMaxxing.Runtime;

internal static class Program
{
    private const int AttachParentProcess = -1;

    private static readonly HashSet<string> DocumentHandlerCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "--document-handler-status",
        "--repair-document-handler",
        "--unregister-document-handler",
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(int processId);

    [STAThread]
    private static int Main(string[] args)
    {
        // CLI document-handler commands must never enter the WinForms document-open path
        // (that shows MessageBox "artifact_extension_required" for flag args).
        if (args.Length > 0 && DocumentHandlerCommands.Contains(args[0]))
        {
            AttachConsole(AttachParentProcess);
            return RunDocumentHandlerCommand(args);
        }

        ApplicationConfiguration.Initialize();
        try
        {
            if (args.Length > 0 && args[0].StartsWith('-'))
            {
                MessageBox.Show(
                    "Unknown option: " + args[0] + "\n\n"
                    + "Supported:\n"
                    + "  --document-handler-status\n"
                    + "  --repair-document-handler\n"
                    + "  --unregister-document-handler\n"
                    + "  <path-to-app.lmxapp>",
                    "LocalMaxxing Runtime",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                return 64;
            }

            var request = ResolveDocumentRequest(args);
            if (request is null)
            {
                return 0;
            }
            Application.Run(new RuntimeForm(request));
            return 0;
        }
        catch (RuntimeHostException error)
        {
            MessageBox.Show(
                $"LocalMaxxing Runtime could not open this application.\n\nReason: {error.Reason}",
                "LocalMaxxing Runtime",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            return 1;
        }
        catch
        {
            MessageBox.Show(
                "LocalMaxxing Runtime could not open this application.\n\nReason: host_failure",
                "LocalMaxxing Runtime",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            return 1;
        }
    }

    private static int RunDocumentHandlerCommand(IReadOnlyList<string> args)
    {
        try
        {
            using var stdout = new StreamWriter(Console.OpenStandardOutput(), Encoding.UTF8)
            {
                AutoFlush = true
            };
            Console.SetOut(stdout);
            using var stderr = new StreamWriter(Console.OpenStandardError(), Encoding.UTF8)
            {
                AutoFlush = true
            };
            Console.SetError(stderr);

            var command = args[0];
            var repairStatus = 0;
            if (string.Equals(command, "--repair-document-handler", StringComparison.OrdinalIgnoreCase))
            {
                var status = DocumentAssociation.Register();
                repairStatus = status.MatchesConsumer ? 0 : 1;
            }
            else if (string.Equals(command, "--unregister-document-handler", StringComparison.OrdinalIgnoreCase))
            {
                DocumentAssociation.Unregister();
            }
            Console.Write(DocumentAssociation.StatusJson(repairStatus: repairStatus) + "\n");
            return repairStatus;
        }
        catch (Exception error)
        {
            var message = error is RuntimeHostException host
                ? host.Reason
                : "document_handler_failed";
            try { Console.Error.WriteLine(message); } catch { }
            return 1;
        }
    }

    private static RuntimeDocumentRequest? ResolveDocumentRequest(IReadOnlyList<string> args)
    {
        if (args.Count == 0)
        {
            using var startup = new StartupForm();
            if (startup.ShowDialog() != DialogResult.OK
                || string.IsNullOrWhiteSpace(startup.SelectedArtifact))
            {
                return null;
            }
            return RuntimeDocumentRequest.Parse(new[] { startup.SelectedArtifact });
        }
        return RuntimeDocumentRequest.Parse(args);
    }
}
