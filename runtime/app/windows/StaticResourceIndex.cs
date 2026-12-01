using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;

namespace LocalMaxxing.Runtime;

internal sealed class StaticResourceIndex
{
    private const int MaximumMarkerBytes = 2 * 1024 * 1024;
    private const int MaximumMemberBytes = 32 * 1024 * 1024;
    private readonly RuntimeActivation activation;
    private readonly IReadOnlyDictionary<string, ResourceRecord> records;

    private StaticResourceIndex(
        RuntimeActivation activation,
        IReadOnlyDictionary<string, ResourceRecord> records)
    {
        this.activation = activation;
        this.records = records;
        HostName = $"app-{activation.ArtifactSha256[..32]}.{activation.ArtifactSha256[32..]}.localmaxxing.local";
        EntryUri = new Uri($"https://{HostName}/{EscapeRelativePath(activation.EntryResourcePath)}");
    }

    internal string HostName { get; }
    internal Uri EntryUri { get; }

    internal static StaticResourceIndex Create(RuntimeActivation activation)
    {
        if (!activation.IsStatic)
        {
            throw new RuntimeHostException("static_runtime_required");
        }
        var markerPath = Path.Combine(activation.CachePath, ".localmaxxing-cache.json");
        PathSafety.RequireRegularFileWithoutReparsePoints(markerPath, "cache_marker");
        var markerBytes = ReadBounded(markerPath, MaximumMarkerBytes, "cache_marker");
        var markerDigest = Convert.ToHexString(SHA256.HashData(markerBytes)).ToLowerInvariant();
        if (markerDigest != activation.CacheManifestSha256)
        {
            throw new RuntimeHostException("cache_manifest_digest_mismatch");
        }
        using var document = JsonDocument.Parse(markerBytes, JsonContracts.DocumentOptions);
        var marker = document.RootElement;
        JsonContracts.RequireKeys(
            marker, "schema_version", "artifact_sha256", "manifest_sha256",
            "artifact_index_sha256", "app_id", "artifact_role", "readiness",
            "product_ready", "legacy_role", "entry_path", "members");
        if (JsonContracts.Int(marker, "schema_version") != 2
            || JsonContracts.String(marker, "artifact_sha256") != activation.ArtifactSha256
            || JsonContracts.String(marker, "app_id") != activation.AppId
            || JsonContracts.String(marker, "artifact_role") != activation.ArtifactRole
            || JsonContracts.String(marker, "readiness") != activation.Readiness
            || JsonContracts.Bool(marker, "product_ready") != activation.ProductReady
            || JsonContracts.Bool(marker, "legacy_role") != activation.LegacyRole
            || JsonContracts.String(marker, "entry_path") != $"content/{activation.EntryResourcePath}")
        {
            throw new RuntimeHostException("cache_marker_binding_mismatch");
        }
        if (!JsonContracts.IsSha256(JsonContracts.String(marker, "manifest_sha256"))
            || !JsonContracts.IsSha256(JsonContracts.String(marker, "artifact_index_sha256")))
        {
            throw new RuntimeHostException("cache_marker_digest_invalid");
        }
        var members = marker.GetProperty("members");
        if (members.ValueKind != JsonValueKind.Array)
        {
            throw new RuntimeHostException("cache_members_invalid");
        }
        var records = new Dictionary<string, ResourceRecord>(StringComparer.Ordinal);
        foreach (var item in members.EnumerateArray())
        {
            JsonContracts.RequireKeys(item, "path", "sha256", "size_bytes");
            var path = JsonContracts.String(item, "path");
            var digest = JsonContracts.String(item, "sha256");
            var size = JsonContracts.Int(item, "size_bytes");
            if (!PathSafety.IsSafeRelativePath(path) || !JsonContracts.IsSha256(digest)
                || size < 0 || size > MaximumMemberBytes)
            {
                throw new RuntimeHostException("cache_members_invalid");
            }
            if (!path.StartsWith("content/", StringComparison.Ordinal))
            {
                continue;
            }
            var resourcePath = path["content/".Length..];
            if (!records.TryAdd(resourcePath, new ResourceRecord(path, digest, size)))
            {
                throw new RuntimeHostException("cache_members_invalid");
            }
        }
        if (!records.ContainsKey(activation.EntryResourcePath))
        {
            throw new RuntimeHostException("cached_entry_missing");
        }
        return new StaticResourceIndex(activation, records);
    }

    internal bool Owns(Uri uri) => uri.Scheme == Uri.UriSchemeHttps
        && string.Equals(uri.Host, HostName, StringComparison.Ordinal)
        && uri.Port == 443 && string.IsNullOrEmpty(uri.UserInfo);

    internal CoreWebView2WebResourceResponse ResponseFor(
        Uri uri,
        CoreWebView2Environment environment)
    {
        if (!Owns(uri) || !TryDecodeRelativePath(uri, out var relative)
            || !records.TryGetValue(relative, out var record))
        {
            return Denied(environment, 404, "Not Found");
        }
        var path = Path.GetFullPath(Path.Combine(
            activation.CachePath,
            record.CachePath.Replace('/', Path.DirectorySeparatorChar)));
        var expectedRoot = Path.TrimEndingDirectorySeparator(activation.ContentRootPath)
            + Path.DirectorySeparatorChar;
        if (!path.StartsWith(expectedRoot, StringComparison.OrdinalIgnoreCase))
        {
            return Denied(environment, 403, "Forbidden");
        }
        try
        {
            PathSafety.RequireRegularFileWithoutReparsePoints(path, "resource");
            var bytes = ReadBounded(path, MaximumMemberBytes, "resource");
            var digest = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            if (bytes.Length != record.SizeBytes || digest != record.Sha256)
            {
                return Denied(environment, 409, "Conflict");
            }
            var headers = $"Content-Type: {MimeType(relative)}\r\n"
                + "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff";
            return environment.CreateWebResourceResponse(
                new MemoryStream(bytes, writable: false), 200, "OK", headers);
        }
        catch
        {
            return Denied(environment, 403, "Forbidden");
        }
    }

    internal static CoreWebView2WebResourceResponse Denied(
        CoreWebView2Environment environment,
        int status,
        string reason)
    {
        return environment.CreateWebResourceResponse(
            new MemoryStream(Array.Empty<byte>(), writable: false),
            status,
            reason,
            "Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff");
    }

    private static byte[] ReadBounded(string path, int maximum, string field)
    {
        using var stream = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read, 16 * 1024,
            FileOptions.SequentialScan);
        if (stream.Length > maximum)
        {
            throw new RuntimeHostException("resource_size_exceeded", field);
        }
        using var output = new MemoryStream((int)stream.Length);
        stream.CopyTo(output);
        if (output.Length > maximum)
        {
            throw new RuntimeHostException("resource_size_exceeded", field);
        }
        return output.ToArray();
    }

    private static bool TryDecodeRelativePath(Uri uri, out string relative)
    {
        relative = "";
        var escaped = uri.GetComponents(UriComponents.Path, UriFormat.UriEscaped);
        if (string.IsNullOrEmpty(escaped))
        {
            return false;
        }
        var parts = escaped.Split('/', StringSplitOptions.None);
        var decoded = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            string value;
            try
            {
                value = Uri.UnescapeDataString(part);
            }
            catch
            {
                return false;
            }
            if (string.IsNullOrEmpty(value) || value is "." or ".."
                || value.Contains('/') || value.Contains('\\') || value.IndexOf('\0') >= 0)
            {
                return false;
            }
            decoded.Add(value);
        }
        relative = string.Join('/', decoded);
        return PathSafety.IsSafeRelativePath(relative);
    }

    private static string EscapeRelativePath(string path) => string.Join(
        '/', path.Split('/').Select(Uri.EscapeDataString));

    private static string MimeType(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".css" => "text/css; charset=utf-8",
        ".gif" => "image/gif",
        ".html" or ".htm" => "text/html; charset=utf-8",
        ".ico" => "image/x-icon",
        ".jpeg" or ".jpg" => "image/jpeg",
        ".js" or ".mjs" => "text/javascript; charset=utf-8",
        ".json" => "application/json; charset=utf-8",
        ".png" => "image/png",
        ".svg" => "image/svg+xml",
        ".txt" => "text/plain; charset=utf-8",
        ".wasm" => "application/wasm",
        ".webp" => "image/webp",
        ".woff" => "font/woff",
        ".woff2" => "font/woff2",
        _ => "application/octet-stream"
    };

    private sealed record ResourceRecord(string CachePath, string Sha256, int SizeBytes);
}
