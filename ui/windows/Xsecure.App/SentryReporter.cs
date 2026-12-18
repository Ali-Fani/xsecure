// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net.Http.Headers;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Xsecure.App.Ipc;

namespace Xsecure.App;

/// <summary>
/// Zero-dependency Sentry Envelope v1 client + privacy scrubber for xsecure.
/// <para>
/// Automatic crash/error reporting is strictly opt-in (<see cref="UiSettings.SentryEnabled"/>).
/// Manual bug reports submitted via <see cref="BugReportDialog"/> always send when configured
/// and user-confirmed. All logs, messages, and stack details pass through <see cref="Scrub"/>
/// before leaving the machine.
/// </para>
/// </summary>
public static class SentryReporter
{
    private const int MaxBreadcrumbs = 50;
    private const int MaxAttachmentBytes = 256 * 1024;
    private const int MaxAutoEventsPerHour = 10;
    private static readonly TimeSpan DedupeWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private static readonly Regex ShareLinkRegex = new(
        @"(?i)\b(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|wireguard|wg|awg|ssh|anytls|shadowtls|naive\+https|naive\+quic|openconnect|socks5?)://\S+",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex CredUrlRegex = new(
        @"(?i)\bhttps?://[^\s/@]+@[^\s]+",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SecretAssignRegex = new(
        @"(?i)\b(Authorization:\s*Bearer\s+|Bearer\s+|password\s*[=:]\s*|pass\s*[=:]\s*|secret\s*[=:]\s*|token\s*[=:]\s*|private_key\s*[=:]\s*|pre_shared_key\s*[=:]\s*|clash_api_secret\s*[=:]\s*)([^\s,"";\r\n]+)",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex UuidRegex = new(
        @"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex UserPathRegex = new(
        @"(?i)\b[A-Z]:\\Users\\[^\\/\s""]+",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex Ipv4Regex = new(
        @"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(15),
    };

    private static readonly object Gate = new();
    private static readonly List<Breadcrumb> Breadcrumbs = [];
    private static readonly Dictionary<string, DateTime> RecentFingerprints = new(StringComparer.Ordinal);
    private static readonly Queue<DateTime> AutoEventTimes = [];

    private static bool _initialized;
    private static string? _rawDsn;
    private static Uri? _envelopeUri;
    private static string? _publicKey;
    private static int _suppressAutoLog;

    private sealed class Breadcrumb
    {
        [JsonPropertyName("timestamp")]
        public string Timestamp { get; set; } = "";

        [JsonPropertyName("category")]
        public string Category { get; set; } = "";

        [JsonPropertyName("level")]
        public string Level { get; set; } = "info";

        [JsonPropertyName("message")]
        public string Message { get; set; } = "";
    }

    public static bool IsConfigured => _envelopeUri is not null && !string.IsNullOrEmpty(_publicKey);

    public static bool IsAutoReportingEnabled => IsConfigured && UiSettings.Current.SentryEnabled;

    public static string UiVersion
    {
        get
        {
            var raw = typeof(SentryReporter).Assembly
                .GetCustomAttributes<AssemblyInformationalVersionAttribute>()
                .FirstOrDefault()?.InformationalVersion ?? "0.1.0";
            var plus = raw.IndexOf('+');
            return plus >= 0 ? raw[..plus] : raw;
        }
    }

    public static void Initialize()
    {
        lock (Gate)
        {
            if (_initialized) return;
            _initialized = true;

            var dsn = ResolveDsn();
            if (!string.IsNullOrWhiteSpace(dsn) && TryParseDsn(dsn, out var uri, out var key, out var normalized))
            {
                _rawDsn = normalized;
                _envelopeUri = uri;
                _publicKey = key;
            }
        }

        Log.EntryLogged += OnUiLogEntry;
        ServiceClient.Instance.LogReceived += OnServiceLogEntry;
        ServiceClient.Instance.StatusChanged += OnStatusChanged;
    }

    private static string? ResolveDsn()
    {
        var env = Environment.GetEnvironmentVariable("XSECURE_SENTRY_DSN");
        if (!string.IsNullOrWhiteSpace(env)) return env.Trim();

        return typeof(SentryReporter).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => string.Equals(a.Key, "SentryDsn", StringComparison.OrdinalIgnoreCase))
            ?.Value?.Trim();
    }

    internal static bool TryParseDsn(string? raw, out Uri? envelopeUri, out string? publicKey, out string? normalized)
    {
        envelopeUri = null;
        publicKey = null;
        normalized = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        if (!Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
            return false;

        var userInfo = uri.UserInfo;
        var colon = userInfo.IndexOf(':');
        var key = colon >= 0 ? userInfo[..colon] : userInfo;
        if (string.IsNullOrWhiteSpace(key)) return false;

        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0) return false;
        var projectId = segments[^1];
        if (string.IsNullOrWhiteSpace(projectId)) return false;

        var prefix = segments.Length > 1 ? "/" + string.Join('/', segments[..^1]) : "";
        var portPart = uri.IsDefaultPort ? "" : $":{uri.Port}";
        var envUrl = $"{uri.Scheme}://{uri.Host}{portPart}{prefix}/api/{projectId}/envelope/";
        if (!Uri.TryCreate(envUrl, UriKind.Absolute, out envelopeUri)) return false;

        publicKey = key;
        normalized = $"{uri.Scheme}://{key}@{uri.Host}{portPart}{prefix}/{projectId}";
        return true;
    }

    /// <summary>Redacts VPN credentials, share links, UUIDs, user paths, and non-loopback IPv4 addresses.</summary>
    public static string Scrub(string? input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        try
        {
            var s = ShareLinkRegex.Replace(input, "<redacted-link>");
            s = CredUrlRegex.Replace(s, "<redacted-url>");
            s = SecretAssignRegex.Replace(s, "$1<redacted>");
            s = UuidRegex.Replace(s, "<uuid>");
            s = UserPathRegex.Replace(s, @"C:\Users\<user>");
            s = Ipv4Regex.Replace(s, m => m.Value is "127.0.0.1" or "0.0.0.0" ? m.Value : "<ip>");
            return s;
        }
        catch (RegexMatchTimeoutException)
        {
            return "<redacted-on-timeout>";
        }
    }

    public static void AddBreadcrumb(string category, string level, string message)
    {
        var clean = Scrub(message);
        if (clean.Length > 400) clean = clean[..400] + "…";
        var item = new Breadcrumb
        {
            Timestamp = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"),
            Category = category,
            Level = level.ToLowerInvariant(),
            Message = clean,
        };
        lock (Gate)
        {
            if (Breadcrumbs.Count >= MaxBreadcrumbs) Breadcrumbs.RemoveAt(0);
            Breadcrumbs.Add(item);
        }
    }

    private static void OnUiLogEntry(LogEntry entry)
    {
        AddBreadcrumb("ui", entry.Level, entry.Message);
        if (entry.Level.Equals("ERROR", StringComparison.OrdinalIgnoreCase) && Volatile.Read(ref _suppressAutoLog) == 0)
        {
            CaptureAutoMessage("ui", "error", entry.Message);
        }
    }

    private static void OnServiceLogEntry(LogEntry entry)
    {
        AddBreadcrumb(entry.Source, entry.Level, entry.Message);
        var isPanic = entry.Message.Contains("PANIC at ", StringComparison.Ordinal);
        if ((entry.Level.Equals("ERROR", StringComparison.OrdinalIgnoreCase) || isPanic)
            && Volatile.Read(ref _suppressAutoLog) == 0)
        {
            CaptureAutoMessage(entry.Source, isPanic ? "fatal" : "error", entry.Message);
        }
    }

    private static void OnStatusChanged(Status st) =>
        AddBreadcrumb("state", st.State == "failed" ? "error" : "info", $"{st.State} ({st.Mode ?? "-"}) {st.Detail}");

    public static void CaptureException(Exception? ex, string context, bool fatal = false)
    {
        if (ex is null || !IsAutoReportingEnabled) return;

        var fingerprint = $"{ex.GetType().FullName}:{context}:{Scrub(ex.Message)}";
        if (!fatal && !AllowAutoEvent(fingerprint)) return;

        var eventId = NewEventId();
        var exceptions = BuildExceptionValues(ex);
        var payload = BuildBaseEvent(
            eventId,
            fatal ? "fatal" : "error",
            Scrub($"{context}: {ex.GetType().Name}: {ex.Message}"),
            new Dictionary<string, string>
            {
                ["report_type"] = fatal ? "crash" : "exception",
                ["component"] = "ui",
            });
        payload["exception"] = new { values = exceptions };

        var envelope = BuildEnvelopeBytes(eventId, payload, feedbackPayload: null, attachmentBytes: null);
        if (fatal)
        {
            try
            {
                SendEnvelopeAsync(envelope, CancellationToken.None).GetAwaiter().GetResult();
            }
            catch (Exception)
            {
                // Process is already terminating; never throw from crash handler.
            }
        }
        else
        {
            _ = SendEnvelopeBestEffortAsync(envelope);
        }
    }

    private static void CaptureAutoMessage(string source, string level, string message)
    {
        if (!IsAutoReportingEnabled) return;
        var clean = Scrub(message);
        var firstLine = clean.Split(['\r', '\n'], 2)[0];
        if (!AllowAutoEvent($"log:{source}:{firstLine}")) return;

        var eventId = NewEventId();
        var payload = BuildBaseEvent(
            eventId,
            level,
            clean,
            new Dictionary<string, string>
            {
                ["report_type"] = "auto_log",
                ["component"] = source,
            });
        var envelope = BuildEnvelopeBytes(eventId, payload, feedbackPayload: null, attachmentBytes: null);
        _ = SendEnvelopeBestEffortAsync(envelope);
    }

    public static async Task<(bool Sent, string? EventId, string? Error)> SubmitBugReportAsync(
        string summary,
        string description,
        string? contactEmail,
        string? diagnosticsAttachment,
        CancellationToken ct = default)
    {
        if (!IsConfigured)
            return (false, null, Strings.T("bug_sentry_unconfigured"));

        var cleanSummary = Scrub(summary).Trim();
        var cleanDesc = Scrub(description).Trim();
        var eventId = NewEventId();

        var tags = new Dictionary<string, string>
        {
            ["report_type"] = "manual",
            ["component"] = "ui",
        };
        var eventPayload = BuildBaseEvent(
            eventId,
            "info",
            string.IsNullOrEmpty(cleanSummary) ? "User bug report" : $"Bug report: {cleanSummary}",
            tags);
        eventPayload["extra"] = new Dictionary<string, object?>
        {
            ["description"] = cleanDesc,
        };

        var feedbackText = string.IsNullOrEmpty(cleanSummary)
            ? cleanDesc
            : $"{cleanSummary}\n\n{cleanDesc}";
        var feedbackContext = new Dictionary<string, object?>
        {
            ["message"] = feedbackText,
            ["associated_event_id"] = eventId,
            ["source"] = "in_app_dialog",
        };
        if (!string.IsNullOrWhiteSpace(contactEmail))
        {
            feedbackContext["contact_email"] = contactEmail.Trim();
        }

        var feedbackPayload = new Dictionary<string, object?>
        {
            ["event_id"] = NewEventId(),
            ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["level"] = "info",
            ["environment"] = EnvironmentName(),
            ["release"] = $"xsecure-ui@{UiVersion}",
            ["contexts"] = new Dictionary<string, object?>
            {
                ["feedback"] = feedbackContext,
            },
        };

        byte[]? attachmentBytes = null;
        if (!string.IsNullOrWhiteSpace(diagnosticsAttachment))
        {
            var scrubbedDiag = Scrub(diagnosticsAttachment);
            var raw = Encoding.UTF8.GetBytes(scrubbedDiag);
            if (raw.Length > MaxAttachmentBytes)
            {
                // Keep the tail (most recent logs) within the attachment size budget.
                attachmentBytes = new byte[MaxAttachmentBytes];
                Buffer.BlockCopy(raw, raw.Length - MaxAttachmentBytes, attachmentBytes, 0, MaxAttachmentBytes);
            }
            else
            {
                attachmentBytes = raw;
            }
        }

        var envelope = BuildEnvelopeBytes(eventId, eventPayload, feedbackPayload, attachmentBytes);
        try
        {
            await SendEnvelopeAsync(envelope, ct).ConfigureAwait(false);
            return (true, eventId, null);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _suppressAutoLog);
            try
            {
                Log.Warn("sending Sentry bug report failed", ex);
            }
            finally
            {
                Interlocked.Decrement(ref _suppressAutoLog);
            }
            return (false, null, ex.Message);
        }
    }

    public static async Task<string> BuildDiagnosticsReportAsync()
    {
        var sb = new StringBuilder();
        var client = ServiceClient.Instance;
        sb.AppendLine("=== xsecure diagnostics (scrubbed) ===");
        sb.AppendLine($"Generated UTC: {DateTime.UtcNow:yyyy-MM-ddTHH:mm:ssZ}");
        sb.AppendLine($"UI Version:    v{UiVersion}");
        sb.AppendLine($"Service Ver:   {(client.ServiceVersion is not null ? $"v{client.ServiceVersion}" : "offline")}");
        sb.AppendLine($"OS:            {RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})");
        sb.AppendLine($"Runtime:       {RuntimeInformation.FrameworkDescription}");
        sb.AppendLine($"Language:      {UiSettings.Current.Language}  Theme: {UiSettings.Current.Theme}");
        sb.AppendLine($"Pipe Up:       {client.IsConnected}");
        if (client.LastStatus is { } st)
        {
            sb.AppendLine($"Status:        state={st.State} mode={st.Mode ?? "-"} engine={st.Engine ?? "-"} tcp_only={st.TcpOnly} ks_blocking={st.KillSwitchBlocking}");
            if (!string.IsNullOrEmpty(st.Detail)) sb.AppendLine($"Status Detail: {Scrub(st.Detail)}");
            if (!string.IsNullOrEmpty(st.Warning)) sb.AppendLine($"Status Warn:   {Scrub(st.Warning)}");
        }

        sb.AppendLine();
        sb.AppendLine("--- Recent UI logs ---");
        foreach (var entry in Log.RecentEntries().TakeLast(150))
        {
            sb.AppendLine(Scrub(entry.Formatted));
        }

        if (client.IsConnected)
        {
            sb.AppendLine();
            sb.AppendLine("--- Recent service / engine logs ---");
            try
            {
                var remote = await client.CallAsync<List<LogEntry>>("logs.tail", new { limit = 150 }).ConfigureAwait(false);
                foreach (var entry in remote)
                {
                    sb.AppendLine(Scrub(entry.Formatted));
                }
            }
            catch (Exception ex)
            {
                sb.AppendLine($"(could not fetch service logs: {Scrub(ex.Message)})");
            }
        }

        return Scrub(sb.ToString());
    }

    private static bool AllowAutoEvent(string fingerprint)
    {
        var now = DateTime.UtcNow;
        lock (Gate)
        {
            while (AutoEventTimes.Count > 0 && now - AutoEventTimes.Peek() > TimeSpan.FromHours(1))
            {
                AutoEventTimes.Dequeue();
            }
            if (AutoEventTimes.Count >= MaxAutoEventsPerHour) return false;

            if (RecentFingerprints.TryGetValue(fingerprint, out var last) && now - last < DedupeWindow)
                return false;

            if (RecentFingerprints.Count > 128)
            {
                foreach (var k in RecentFingerprints.Where(kv => now - kv.Value >= DedupeWindow).Select(kv => kv.Key).ToList())
                {
                    RecentFingerprints.Remove(k);
                }
            }

            RecentFingerprints[fingerprint] = now;
            AutoEventTimes.Enqueue(now);
            return true;
        }
    }

    private static Dictionary<string, object?> BuildBaseEvent(
        string eventId,
        string level,
        string message,
        Dictionary<string, string> extraTags)
    {
        List<Breadcrumb> crumbs;
        lock (Gate)
        {
            crumbs = [.. Breadcrumbs];
        }

        var client = ServiceClient.Instance;
        var tags = new Dictionary<string, string>(extraTags)
        {
            ["ui_version"] = UiVersion,
            ["service_version"] = client.ServiceVersion ?? "offline",
            ["language"] = UiSettings.Current.Language,
            ["theme"] = UiSettings.Current.Theme,
            ["os_arch"] = RuntimeInformation.OSArchitecture.ToString(),
        };

        var st = client.LastStatus;
        return new Dictionary<string, object?>
        {
            ["event_id"] = eventId,
            ["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["platform"] = "csharp",
            ["level"] = level,
            ["release"] = $"xsecure-ui@{UiVersion}",
            ["environment"] = EnvironmentName(),
            ["message"] = new Dictionary<string, object?> { ["formatted"] = message },
            ["tags"] = tags,
            ["contexts"] = new Dictionary<string, object?>
            {
                ["app"] = new Dictionary<string, object?>
                {
                    ["app_name"] = "xsecure",
                    ["app_version"] = UiVersion,
                },
                ["os"] = new Dictionary<string, object?>
                {
                    ["name"] = "Windows",
                    ["version"] = Environment.OSVersion.Version.ToString(),
                },
                ["xsecure"] = new Dictionary<string, object?>
                {
                    ["pipe_connected"] = client.IsConnected,
                    ["service_version"] = client.ServiceVersion,
                    ["state"] = st?.State,
                    ["mode"] = st?.Mode,
                    ["engine"] = st?.Engine,
                    ["kill_switch_blocking"] = st?.KillSwitchBlocking ?? false,
                },
            },
            ["breadcrumbs"] = new Dictionary<string, object?> { ["values"] = crumbs },
        };
    }

    private static List<Dictionary<string, object?>> BuildExceptionValues(Exception root)
    {
        var list = new List<Dictionary<string, object?>>();
        for (Exception? cur = root; cur is not null && list.Count < 4; cur = cur.InnerException)
        {
            var trace = new StackTrace(cur, fNeedFileInfo: true);
            var frames = new List<Dictionary<string, object?>>();
            foreach (var f in (trace.GetFrames() ?? []).Reverse())
            {
                var method = f.GetMethod();
                var fileName = f.GetFileName();
                var line = f.GetFileLineNumber();
                frames.Add(new Dictionary<string, object?>
                {
                    ["function"] = method is null ? "<unknown>" : $"{method.DeclaringType?.FullName}.{method.Name}",
                    ["filename"] = string.IsNullOrEmpty(fileName) ? null : Scrub(Path.GetFileName(fileName)),
                    ["lineno"] = line > 0 ? line : null,
                    ["in_app"] = method?.DeclaringType?.Namespace?.StartsWith("Xsecure", StringComparison.Ordinal) ?? false,
                });
            }

            list.Add(new Dictionary<string, object?>
            {
                ["type"] = cur.GetType().FullName ?? cur.GetType().Name,
                ["value"] = Scrub(cur.Message),
                ["stacktrace"] = frames.Count > 0 ? new Dictionary<string, object?> { ["frames"] = frames } : null,
            });
        }
        list.Reverse();
        return list;
    }

    private static byte[] BuildEnvelopeBytes(
        string eventId,
        object eventPayload,
        object? feedbackPayload,
        byte[]? attachmentBytes)
    {
        using var ms = new MemoryStream();
        void WriteLf() => ms.WriteByte((byte)'\n');
        void WriteJsonLine(object obj)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(obj, JsonOptions);
            ms.Write(bytes, 0, bytes.Length);
            WriteLf();
        }
        void WriteItem(string itemType, byte[] payload, string contentType, string? filename = null, string? attachmentType = null)
        {
            var hdr = new Dictionary<string, object?>
            {
                ["type"] = itemType,
                ["length"] = payload.Length,
                ["content_type"] = contentType,
            };
            if (filename is not null) hdr["filename"] = filename;
            if (attachmentType is not null) hdr["attachment_type"] = attachmentType;
            WriteJsonLine(hdr);
            ms.Write(payload, 0, payload.Length);
            WriteLf();
        }

        WriteJsonLine(new Dictionary<string, object?>
        {
            ["event_id"] = eventId,
            ["sent_at"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"),
            ["dsn"] = _rawDsn,
            ["sdk"] = new Dictionary<string, object?>
            {
                ["name"] = "xsecure.ui.sentry",
                ["version"] = UiVersion,
            },
        });

        WriteItem("event", JsonSerializer.SerializeToUtf8Bytes(eventPayload, JsonOptions), "application/json");
        if (feedbackPayload is not null)
        {
            WriteItem("feedback", JsonSerializer.SerializeToUtf8Bytes(feedbackPayload, JsonOptions), "application/json");
        }
        if (attachmentBytes is { Length: > 0 })
        {
            WriteItem("attachment", attachmentBytes, "text/plain", "diagnostics.txt", "event.attachment");
        }
        return ms.ToArray();
    }

    private static async Task SendEnvelopeBestEffortAsync(byte[] envelope)
    {
        try
        {
            await SendEnvelopeAsync(envelope, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _suppressAutoLog);
            try
            {
                Log.Warn($"Sentry auto-upload failed ({ex.GetType().Name})");
            }
            finally
            {
                Interlocked.Decrement(ref _suppressAutoLog);
            }
        }
    }

    private static async Task SendEnvelopeAsync(byte[] envelope, CancellationToken ct)
    {
        if (_envelopeUri is null || string.IsNullOrEmpty(_publicKey))
            throw new InvalidOperationException("Sentry DSN is not configured");

        using var req = new HttpRequestMessage(HttpMethod.Post, _envelopeUri);
        req.Headers.Add("X-Sentry-Auth", $"Sentry sentry_version=7, sentry_client=xsecure.ui.sentry/{UiVersion}, sentry_key={_publicKey}");
        req.Content = new ByteArrayContent(envelope);
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/x-sentry-envelope");

        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"Sentry returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase})");
        }
    }

    private static string EnvironmentName()
    {
#if DEBUG
        return "development";
#else
        return "production";
#endif
    }

    private static string NewEventId() => Guid.NewGuid().ToString("N");
}
