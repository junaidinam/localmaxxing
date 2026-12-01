using System.Security.Cryptography;
using System.Text.Json;

namespace LocalMaxxing.Runtime;

internal sealed class RuntimeHostException : Exception
{
    internal RuntimeHostException(string reason, string field = "")
        : base(string.IsNullOrEmpty(field) ? reason : $"{reason}: {field}")
    {
        Reason = reason;
        Field = field;
    }

    internal string Reason { get; }
    internal string Field { get; }
}

internal sealed record RuntimeDocumentRequest(string CanonicalArtifactPath)
{
    internal static RuntimeDocumentRequest Parse(IReadOnlyList<string> args)
    {
        if (args.Count != 1)
        {
            throw new RuntimeHostException("single_artifact_required", "artifact");
        }
        var selected = args[0];
        if (string.IsNullOrWhiteSpace(selected) || selected.IndexOf('\0') >= 0)
        {
            throw new RuntimeHostException("artifact_path_invalid", "artifact");
        }
        if (!Path.IsPathFullyQualified(selected)
            || !string.Equals(Path.GetExtension(selected), ".lmxapp", StringComparison.OrdinalIgnoreCase))
        {
            throw new RuntimeHostException("artifact_extension_required", "artifact");
        }
        var canonical = Path.GetFullPath(selected);
        if (OperatingSystem.IsWindows() && new Uri(canonical).IsUnc)
        {
            throw new RuntimeHostException("remote_artifact_rejected", "artifact");
        }
        PathSafety.RequireRegularFileWithoutReparsePoints(canonical, "artifact");
        return new RuntimeDocumentRequest(canonical);
    }
}

internal sealed record RuntimeAppWindow(int Width, int Height, int MinimumWidth, int MinimumHeight);

internal sealed record RuntimeLaunchRequest(
    string ArtifactSha256,
    string CacheManifestSha256,
    string ResourceNamespace,
    string EntryResourcePath,
    string AppId,
    string Name,
    string Version,
    string RuntimeKind,
    string ArtifactRole,
    string Readiness,
    string NetworkPolicy,
    string FilesystemPolicy,
    string ExecutionPolicy);

internal sealed record RuntimeActivation(
    string CanonicalArtifactPath,
    string ArtifactSha256,
    string CachePath,
    string CacheManifestSha256,
    string ResourceNamespace,
    string ContentRootPath,
    string EntryResourcePath,
    string AppId,
    string Name,
    string Version,
    string ArtifactRole,
    string Readiness,
    bool ProductReady,
    bool LegacyRole,
    string RuntimeKind,
    string LaunchMode,
    string ResourceTransport,
    string NavigationPolicy,
    string NetworkPolicy,
    string FilesystemPolicy,
    RuntimeAppWindow Window,
    IReadOnlyList<string> AcceptanceWorkflows,
    bool CacheReused,
    RuntimeLaunchRequest LaunchRequest)
{
    internal bool IsStatic => RuntimeKind == "static_web";
    internal bool IsPython => RuntimeKind == "python_stdlib_web";

    internal static RuntimeActivation Parse(
        byte[] payload,
        RuntimeDocumentRequest request,
        string privateCacheRoot)
    {
        using var document = JsonDocument.Parse(payload, JsonContracts.DocumentOptions);
        var envelope = document.RootElement;
        JsonContracts.RequireKeys(
            envelope, "schema_version", "runtime", "ok", "activation", "launch_request");
        if (JsonContracts.Int(envelope, "schema_version") != 1
            || JsonContracts.String(envelope, "runtime") != "LocalMaxxing Runtime"
            || !JsonContracts.Bool(envelope, "ok")
            || envelope.TryGetProperty("operation", out _))
        {
            throw new RuntimeHostException("activation_response_invalid");
        }
        var value = JsonContracts.Object(envelope, "activation");
        var activation = ParseActivationObject(value);
        var launch = ParseLaunchRequest(JsonContracts.Object(envelope, "launch_request"));
        activation = activation with { LaunchRequest = launch };
        activation.Validate(request, privateCacheRoot);
        return activation;
    }

    /// <summary>
    /// Legacy Studio document-opener wire: outer envelope still carries
    /// <c>operation: app-activate</c>. Kept for contract-test coverage of the
    /// historical envelope; Runtime open uses <see cref="Parse"/>.
    /// </summary>
    internal static RuntimeActivation ParseLegacyAppActivate(
        byte[] payload,
        RuntimeDocumentRequest request)
    {
        using var document = JsonDocument.Parse(payload, JsonContracts.DocumentOptions);
        var envelope = document.RootElement;
        JsonContracts.RequireKeys(envelope, "schema_version", "operation", "ok", "activation");
        if (JsonContracts.Int(envelope, "schema_version") != 1
            || JsonContracts.String(envelope, "operation") != "app-activate"
            || !JsonContracts.Bool(envelope, "ok"))
        {
            throw new RuntimeHostException("activation_response_invalid");
        }
        var activation = ParseActivationObject(JsonContracts.Object(envelope, "activation"));
        activation = activation with
        {
            LaunchRequest = new RuntimeLaunchRequest(
                activation.ArtifactSha256,
                activation.CacheManifestSha256,
                activation.ResourceNamespace,
                activation.EntryResourcePath,
                activation.AppId,
                activation.Name,
                activation.Version,
                activation.RuntimeKind,
                activation.ArtifactRole,
                activation.Readiness,
                activation.NetworkPolicy,
                activation.FilesystemPolicy,
                activation.IsStatic
                    ? "static-policy-eligible"
                    : "denied-without-executable-trust")
        };
        activation.ValidateLegacy(request);
        return activation;
    }

    private static RuntimeActivation ParseActivationObject(JsonElement value)
    {
        JsonContracts.RequireKeys(
            value,
            "schema_version", "canonical_artifact_path", "artifact_sha256", "cache_path",
            "cache_manifest_sha256", "resource_namespace", "content_root_path",
            "entry_resource_path", "app_id", "name", "version", "runtime_kind",
            "launch_mode", "resource_transport", "navigation_policy", "network_policy",
            "filesystem_policy", "window", "acceptance_workflows", "cache_reused",
            "artifact_role", "readiness", "product_ready", "legacy_role");
        if (JsonContracts.Int(value, "schema_version") != 2)
        {
            throw new RuntimeHostException("activation_schema_unsupported", "schema_version");
        }
        var windowValue = JsonContracts.Object(value, "window");
        JsonContracts.RequireKeys(windowValue, "width", "height", "minimum_width", "minimum_height");
        var window = new RuntimeAppWindow(
            JsonContracts.Int(windowValue, "width"),
            JsonContracts.Int(windowValue, "height"),
            JsonContracts.Int(windowValue, "minimum_width"),
            JsonContracts.Int(windowValue, "minimum_height"));
        var workflows = JsonContracts.StringArray(value, "acceptance_workflows");
        return new RuntimeActivation(
            JsonContracts.String(value, "canonical_artifact_path"),
            JsonContracts.String(value, "artifact_sha256"),
            JsonContracts.String(value, "cache_path"),
            JsonContracts.String(value, "cache_manifest_sha256"),
            JsonContracts.String(value, "resource_namespace"),
            JsonContracts.String(value, "content_root_path"),
            JsonContracts.String(value, "entry_resource_path"),
            JsonContracts.String(value, "app_id"),
            JsonContracts.String(value, "name"),
            JsonContracts.String(value, "version"),
            JsonContracts.String(value, "artifact_role"),
            JsonContracts.String(value, "readiness"),
            JsonContracts.Bool(value, "product_ready"),
            JsonContracts.Bool(value, "legacy_role"),
            JsonContracts.String(value, "runtime_kind"),
            JsonContracts.String(value, "launch_mode"),
            JsonContracts.String(value, "resource_transport"),
            JsonContracts.String(value, "navigation_policy"),
            JsonContracts.String(value, "network_policy"),
            JsonContracts.String(value, "filesystem_policy"),
            window,
            workflows,
            JsonContracts.Bool(value, "cache_reused"),
            LaunchRequest: null!);
    }

    private static RuntimeLaunchRequest ParseLaunchRequest(JsonElement value)
    {
        JsonContracts.RequireKeys(
            value,
            "artifact_sha256", "cache_manifest_sha256", "resource_namespace",
            "entry_resource_path", "app_id", "name", "version", "runtime_kind",
            "artifact_role", "readiness", "network_policy", "filesystem_policy",
            "execution_policy");
        return new RuntimeLaunchRequest(
            JsonContracts.String(value, "artifact_sha256"),
            JsonContracts.String(value, "cache_manifest_sha256"),
            JsonContracts.String(value, "resource_namespace"),
            JsonContracts.String(value, "entry_resource_path"),
            JsonContracts.String(value, "app_id"),
            JsonContracts.String(value, "name"),
            JsonContracts.String(value, "version"),
            JsonContracts.String(value, "runtime_kind"),
            JsonContracts.String(value, "artifact_role"),
            JsonContracts.String(value, "readiness"),
            JsonContracts.String(value, "network_policy"),
            JsonContracts.String(value, "filesystem_policy"),
            JsonContracts.String(value, "execution_policy"));
    }

    internal void Validate(RuntimeDocumentRequest request, string privateCacheRoot)
    {
        ValidateCommon(request);
        if (!PathSafety.IsUnder(CachePath, privateCacheRoot))
        {
            throw new RuntimeHostException("activation_mismatch", "cache_path");
        }
        // Milestone 2 standalone Runtime open path: sealed static_web only.
        if (!(IsStatic
            && LaunchMode == "embedded_webview"
            && ResourceTransport == "app-resource"
            && NavigationPolicy == "packaged-content-only"
            && NetworkPolicy == "none"
            && FilesystemPolicy == "app-data-only"))
        {
            throw new RuntimeHostException("activation_policy_mismatch", "runtime_kind");
        }
        ValidateLaunchRequest();
    }

    internal void ValidateLegacy(RuntimeDocumentRequest request)
    {
        ValidateCommon(request);
        ValidateStaticOrPythonPolicy();
    }

    private void ValidateCommon(RuntimeDocumentRequest request)
    {
        if (!PathSafety.SamePath(CanonicalArtifactPath, request.CanonicalArtifactPath))
        {
            throw new RuntimeHostException("activation_mismatch", "canonical_artifact_path");
        }
        if (!JsonContracts.IsSha256(ArtifactSha256)
            || !JsonContracts.IsSha256(CacheManifestSha256)
            || ResourceNamespace != ArtifactSha256)
        {
            throw new RuntimeHostException("activation_mismatch", "digest");
        }
        var roleReadiness = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["project_shell"] = "project_created",
            ["generated_preview"] = "verified_preview",
            ["product_candidate"] = "verification_passed",
            ["generated_application"] = "product_ready",
        };
        if (!roleReadiness.TryGetValue(ArtifactRole, out var expectedReadiness)
            || Readiness != expectedReadiness
            || ProductReady != (ArtifactRole == "generated_application")
            || (LegacyRole && ArtifactRole != "project_shell"))
        {
            throw new RuntimeHostException("activation_mismatch", "artifact_role");
        }
        PathSafety.RequireDirectoryWithoutReparsePoints(CachePath, "cache_path");
        PathSafety.RequireDirectoryWithoutReparsePoints(ContentRootPath, "content_root_path");
        if (!string.Equals(Path.GetFileName(CachePath), ArtifactSha256, StringComparison.Ordinal)
            || !PathSafety.SamePath(ContentRootPath, Path.Combine(CachePath, "content")))
        {
            throw new RuntimeHostException("activation_mismatch", "content_root_path");
        }
        if (!PathSafety.IsSafeRelativePath(EntryResourcePath))
        {
            throw new RuntimeHostException("activation_mismatch", "entry_resource_path");
        }
        if (string.IsNullOrWhiteSpace(AppId) || string.IsNullOrWhiteSpace(Name)
            || Name.Length > 120 || string.IsNullOrWhiteSpace(Version) || Version.Length > 128
            || AcceptanceWorkflows.Count == 0 || AcceptanceWorkflows.Any(string.IsNullOrWhiteSpace))
        {
            throw new RuntimeHostException("activation_mismatch", "identity");
        }
        if (Window.Width is < 320 or > 7680 || Window.MinimumWidth is < 320 or > 7680
            || Window.Height is < 240 or > 4320 || Window.MinimumHeight is < 240 or > 4320
            || Window.MinimumWidth > Window.Width || Window.MinimumHeight > Window.Height)
        {
            throw new RuntimeHostException("activation_mismatch", "window");
        }
    }

    private void ValidateStaticOrPythonPolicy()
    {
        var staticPolicy = IsStatic
            && LaunchMode == "embedded_webview"
            && ResourceTransport == "app-resource"
            && NavigationPolicy == "packaged-content-only"
            && NetworkPolicy == "none";
        var pythonPolicy = IsPython
            && LaunchMode == "supervised_loopback"
            && ResourceTransport == "authenticated_loopback_http"
            && NavigationPolicy == "same_origin_loopback_only"
            && NetworkPolicy == "loopback-only";
        if ((!staticPolicy && !pythonPolicy) || FilesystemPolicy != "app-data-only")
        {
            throw new RuntimeHostException("activation_policy_mismatch", "runtime_kind");
        }
    }

    private void ValidateLaunchRequest()
    {
        var launch = LaunchRequest
            ?? throw new RuntimeHostException("activation_response_invalid", "launch_request");
        if (launch.ArtifactSha256 != ArtifactSha256
            || launch.CacheManifestSha256 != CacheManifestSha256
            || launch.ResourceNamespace != ResourceNamespace
            || launch.EntryResourcePath != EntryResourcePath
            || launch.AppId != AppId
            || launch.Name != Name
            || launch.Version != Version
            || launch.RuntimeKind != RuntimeKind
            || launch.ArtifactRole != ArtifactRole
            || launch.Readiness != Readiness
            || launch.NetworkPolicy != NetworkPolicy
            || launch.FilesystemPolicy != FilesystemPolicy)
        {
            throw new RuntimeHostException("activation_mismatch", "launch_request");
        }
        var expectedPolicy = IsStatic
            ? "static-policy-eligible"
            : "denied-without-executable-trust";
        if (launch.ExecutionPolicy != expectedPolicy)
        {
            throw new RuntimeHostException("activation_mismatch", "execution_policy");
        }
    }
}

internal sealed record RuntimeBackendSession(
    Guid SessionId,
    string AppId,
    string ArtifactSha256,
    bool CacheReused,
    Uri Origin,
    string BearerToken,
    string StatePath)
{
    internal string Realm => $"LocalMaxxing Generated App {SessionId:D}";

    internal static RuntimeBackendSession Parse(byte[] payload, RuntimeActivation activation)
    {
        using var document = JsonDocument.Parse(payload, JsonContracts.DocumentOptions);
        var envelope = document.RootElement;
        JsonContracts.RequireKeys(envelope, "schema_version", "runtime", "ok", "session");
        if (JsonContracts.Int(envelope, "schema_version") != 1
            || JsonContracts.String(envelope, "runtime") != "LocalMaxxing Runtime"
            || !JsonContracts.Bool(envelope, "ok")
            || envelope.TryGetProperty("operation", out _))
        {
            throw new RuntimeHostException("backend_response_invalid");
        }
        var value = JsonContracts.Object(envelope, "session");
        JsonContracts.RequireKeys(
            value, "schema_version", "session_id", "app_id", "artifact_sha256",
            "cache_reused", "origin", "bearer_token", "state_path", "supervisor", "backend");
        if (JsonContracts.Int(value, "schema_version") != 1
            || !Guid.TryParse(JsonContracts.String(value, "session_id"), out var sessionId))
        {
            throw new RuntimeHostException("backend_response_invalid", "session_id");
        }
        JsonContracts.ValidateProcessIdentity(JsonContracts.Object(value, "supervisor"));
        JsonContracts.ValidateProcessIdentity(JsonContracts.Object(value, "backend"));
        var originText = JsonContracts.String(value, "origin");
        if (!Uri.TryCreate(originText, UriKind.Absolute, out var origin)
            || origin.Scheme != Uri.UriSchemeHttp || origin.Host != "127.0.0.1"
            || origin.Port is < 1 or > 65535 || origin.AbsolutePath != "/"
            || !string.IsNullOrEmpty(origin.Query) || !string.IsNullOrEmpty(origin.Fragment)
            || !string.IsNullOrEmpty(origin.UserInfo))
        {
            throw new RuntimeHostException("backend_response_invalid", "origin");
        }
        var token = JsonContracts.String(value, "bearer_token");
        var appId = JsonContracts.String(value, "app_id");
        var digest = JsonContracts.String(value, "artifact_sha256");
        var statePath = JsonContracts.String(value, "state_path");
        if (appId != activation.AppId || digest != activation.ArtifactSha256
            || token.Length is < 32 or > 256 || token.Any(char.IsWhiteSpace)
            || !Path.IsPathFullyQualified(statePath))
        {
            throw new RuntimeHostException("backend_session_mismatch");
        }
        return new RuntimeBackendSession(
            sessionId, appId, digest, JsonContracts.Bool(value, "cache_reused"),
            origin, token, Path.GetFullPath(statePath));
    }

    internal bool Owns(Uri uri) => uri.Scheme == Uri.UriSchemeHttp
        && uri.Host == "127.0.0.1" && uri.Port == Origin.Port
        && string.IsNullOrEmpty(uri.UserInfo);
}

internal static class JsonContracts
{
    internal static readonly JsonDocumentOptions DocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 32
    };

    internal static void RequireKeys(JsonElement value, params string[] expected)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            throw new RuntimeHostException("response_object_required");
        }
        var actual = value.EnumerateObject().Select(item => item.Name).ToArray();
        if (actual.Length != expected.Length
            || actual.Distinct(StringComparer.Ordinal).Count() != actual.Length
            || !actual.ToHashSet(StringComparer.Ordinal).SetEquals(expected))
        {
            throw new RuntimeHostException("response_keys_invalid");
        }
    }

    internal static JsonElement Object(JsonElement value, string name)
    {
        var item = value.GetProperty(name);
        if (item.ValueKind != JsonValueKind.Object)
        {
            throw new RuntimeHostException("response_field_invalid", name);
        }
        return item;
    }

    internal static string String(JsonElement value, string name)
    {
        var item = value.GetProperty(name);
        if (item.ValueKind != JsonValueKind.String)
        {
            throw new RuntimeHostException("response_field_invalid", name);
        }
        return item.GetString()!;
    }

    internal static int Int(JsonElement value, string name)
    {
        var item = value.GetProperty(name);
        if (item.ValueKind != JsonValueKind.Number || !item.TryGetInt32(out var result))
        {
            throw new RuntimeHostException("response_field_invalid", name);
        }
        return result;
    }

    internal static bool Bool(JsonElement value, string name)
    {
        var item = value.GetProperty(name);
        if (item.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new RuntimeHostException("response_field_invalid", name);
        }
        return item.GetBoolean();
    }

    internal static IReadOnlyList<string> StringArray(JsonElement value, string name)
    {
        var item = value.GetProperty(name);
        if (item.ValueKind != JsonValueKind.Array)
        {
            throw new RuntimeHostException("response_field_invalid", name);
        }
        var result = item.EnumerateArray().Select(entry =>
        {
            if (entry.ValueKind != JsonValueKind.String)
            {
                throw new RuntimeHostException("response_field_invalid", name);
            }
            return entry.GetString()!;
        }).ToArray();
        return result;
    }

    internal static bool IsSha256(string value) => value.Length == 64
        && value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    internal static void ValidateProcessIdentity(JsonElement value)
    {
        RequireKeys(value, "pid", "birth_time");
        if (Int(value, "pid") < 1
            || value.GetProperty("birth_time").ValueKind != JsonValueKind.Number
            || !value.GetProperty("birth_time").TryGetDouble(out var birthTime)
            || birthTime <= 0)
        {
            throw new RuntimeHostException("backend_response_invalid", "process_identity");
        }
    }
}

internal static class PathSafety
{
    internal static string PrivateCacheRoot()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            throw new RuntimeHostException("localappdata_unavailable", "cache_root");
        }
        var root = Path.GetFullPath(Path.Combine(localAppData, "LocalMaxxing", "Runtime", "cache"));
        Directory.CreateDirectory(root);
        RequireDirectoryWithoutReparsePoints(root, "cache_root");
        return root;
    }

    internal static string PrivateWebView2Root()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            throw new RuntimeHostException("localappdata_unavailable", "webview_data_root");
        }
        var root = Path.GetFullPath(Path.Combine(localAppData, "LocalMaxxing", "Runtime", "WebView2"));
        Directory.CreateDirectory(root);
        RequireDirectoryWithoutReparsePoints(root, "webview_data_root");
        return root;
    }

    internal static bool IsUnder(string path, string root)
    {
        var selected = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var expectedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root))
            + Path.DirectorySeparatorChar;
        return selected.StartsWith(expectedRoot, StringComparison.OrdinalIgnoreCase)
            || SamePath(selected, root);
    }

    internal static bool SamePath(string first, string second) => string.Equals(
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(first)),
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(second)),
        StringComparison.OrdinalIgnoreCase);

    internal static bool IsSafeRelativePath(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.IndexOf('\0') >= 0
            || value.Contains('\\') || Path.IsPathFullyQualified(value))
        {
            return false;
        }
        var parts = value.Split('/', StringSplitOptions.None);
        return parts.Length > 0 && parts.All(part => part.Length > 0 && part is not "." and not "..");
    }

    internal static void RequireRegularFileWithoutReparsePoints(string path, string field)
    {
        if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.Directory) != 0)
        {
            throw new RuntimeHostException("regular_file_required", field);
        }
        RequireNoReparsePoints(path, field);
    }

    internal static void RequireDirectoryWithoutReparsePoints(string path, string field)
    {
        if (!Directory.Exists(path))
        {
            throw new RuntimeHostException("directory_required", field);
        }
        RequireNoReparsePoints(path, field);
    }

    internal static void RequireNoReparsePoints(string path, string field)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        var current = Path.GetFullPath(path);
        while (!string.IsNullOrEmpty(current))
        {
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            {
                throw new RuntimeHostException("reparse_point_rejected", field);
            }
            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || SamePath(parent, current))
            {
                break;
            }
            current = parent;
        }
    }

    internal static string Sha256File(string path)
    {
        using var stream = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read, 16 * 1024,
            FileOptions.SequentialScan);
        var digest = SHA256.HashData(stream);
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}
