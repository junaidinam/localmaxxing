using System.Diagnostics;
using System.Text.Json;

namespace LocalMaxxing.Runtime;

internal sealed class LocalMaxxingCoreClient
{
    private const int MaximumResponseBytes = 2 * 1024 * 1024;
    private static readonly TimeSpan ActivationTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan BackendStartTimeout = TimeSpan.FromSeconds(310);
    private static readonly TimeSpan BackendStopTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan DiagnosticsTimeout = TimeSpan.FromSeconds(15);
    private readonly string executablePath;
    private readonly string privateCacheRoot;

    internal string ExecutablePath => executablePath;
    internal string PrivateCacheRoot => privateCacheRoot;

    internal LocalMaxxingCoreClient()
    {
        executablePath = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "core", "localmaxxing-runtime.exe"));
        PathSafety.RequireRegularFileWithoutReparsePoints(executablePath, "core");
        privateCacheRoot = PathSafety.PrivateCacheRoot();
    }

    internal async Task<RuntimeActivation> PrepareOpenAsync(
        RuntimeDocumentRequest request,
        CancellationToken cancellationToken)
    {
        var expectedSha256 = PathSafety.Sha256File(request.CanonicalArtifactPath);
        var response = await RunAsync(
            new[]
            {
                "prepare-open", request.CanonicalArtifactPath,
                "--cache-root", privateCacheRoot,
                "--expected-sha256", expectedSha256,
                "--json"
            },
            ActivationTimeout,
            cancellationToken);
        RequireSuccess(response, "activation_core_rejected");
        try
        {
            return RuntimeActivation.Parse(
                response.StandardOutput, request, privateCacheRoot);
        }
        catch (RuntimeHostException)
        {
            throw;
        }
        catch
        {
            throw new RuntimeHostException("activation_response_invalid");
        }
    }

    internal async Task<RuntimeBackendSession> StartBackendAsync(
        RuntimeActivation activation,
        CancellationToken cancellationToken)
    {
        var response = await RunAsync(
            new[]
            {
                "app-backend-start", activation.CanonicalArtifactPath,
                "--parent-pid", Environment.ProcessId.ToString(),
                "--cache-root", privateCacheRoot,
                "--json"
            },
            BackendStartTimeout,
            cancellationToken);
        RequireSuccess(response, "backend_start_rejected");
        try
        {
            return RuntimeBackendSession.Parse(response.StandardOutput, activation);
        }
        catch (RuntimeHostException)
        {
            throw;
        }
        catch
        {
            throw new RuntimeHostException("backend_response_invalid");
        }
    }

    internal async Task StopBackendAsync(
        RuntimeBackendSession session,
        CancellationToken cancellationToken)
    {
        var response = await RunAsync(
            new[]
            {
                "app-backend-stop", session.StatePath, "--json"
            },
            BackendStopTimeout,
            cancellationToken);
        RequireSuccess(response, "backend_stop_rejected");
    }

    internal async Task<JsonDocument> ReaderCapabilitiesAsync(CancellationToken cancellationToken)
    {
        var response = await RunAsync(
            new[] { "reader-capabilities", "--json" },
            DiagnosticsTimeout,
            cancellationToken);
        RequireSuccess(response, "reader_capabilities_rejected");
        return JsonDocument.Parse(response.StandardOutput, JsonContracts.DocumentOptions);
    }

    internal async Task<JsonDocument> RuntimeDependencyIdentityAsync(
        CancellationToken cancellationToken)
    {
        var response = await RunAsync(
            new[] { "runtime-dependency-identity", "--json" },
            DiagnosticsTimeout,
            cancellationToken);
        RequireSuccess(response, "runtime_dependency_identity_rejected");
        return JsonDocument.Parse(response.StandardOutput, JsonContracts.DocumentOptions);
    }

    private static void RequireSuccess(CoreCommandResult response, string reason)
    {
        if (response.ExitCode != 0)
        {
            throw new RuntimeHostException(reason);
        }
    }

    private async Task<CoreCommandResult> RunAsync(
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo
        {
            FileName = executablePath,
            WorkingDirectory = AppContext.BaseDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }
        var retainedEnvironment = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in new[]
        {
            "HOME", "LANG", "LC_ALL", "PATH", "TEMP", "TMP", "USER",
            "USERNAME", "USERPROFILE"
        })
        {
            var value = Environment.GetEnvironmentVariable(name);
            if (!string.IsNullOrEmpty(value))
            {
                retainedEnvironment[name] = value;
            }
        }
        process.StartInfo.Environment.Clear();
        foreach (var item in retainedEnvironment)
        {
            process.StartInfo.Environment[item.Key] = item.Value;
        }
        try
        {
            if (!process.Start())
            {
                throw new RuntimeHostException("core_launch_failed");
            }
        }
        catch (RuntimeHostException)
        {
            throw;
        }
        catch
        {
            throw new RuntimeHostException("core_launch_failed");
        }
        process.StandardInput.Close();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        var stdoutTask = ReadBoundedAsync(process.StandardOutput.BaseStream, deadline.Token);
        var stderrTask = ReadBoundedAsync(process.StandardError.BaseStream, deadline.Token);
        try
        {
            await process.WaitForExitAsync(deadline.Token);
            var output = await stdoutTask;
            _ = await stderrTask;
            return new CoreCommandResult(process.ExitCode, output);
        }
        catch (OperationCanceledException)
        {
            TryKill(process);
            throw new RuntimeHostException(
                cancellationToken.IsCancellationRequested ? "core_cancelled" : "core_timeout");
        }
        catch (RuntimeHostException)
        {
            TryKill(process);
            throw;
        }
        catch
        {
            TryKill(process);
            throw new RuntimeHostException("core_command_failed");
        }
    }

    private static async Task<byte[]> ReadBoundedAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var output = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var count = await stream.ReadAsync(buffer, cancellationToken);
            if (count == 0)
            {
                return output.ToArray();
            }
            if (output.Length + count > MaximumResponseBytes)
            {
                throw new RuntimeHostException("core_response_too_large");
            }
            output.Write(buffer, 0, count);
        }
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(5_000);
            }
        }
        catch
        {
            // Parent identity monitoring remains the final backend cleanup boundary.
        }
    }

    private sealed record CoreCommandResult(int ExitCode, byte[] StandardOutput);
}
