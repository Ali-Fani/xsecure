// SPDX-License-Identifier: MIT

using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.UI.Xaml;

namespace Xsecure.App.Ipc;

/// <summary>JSON settings shared by every pipe DTO (shapes: docs/ipc-schema.json).</summary>
public static class Wire
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}

public sealed class Empty { }

public sealed class Request
{
    public long Id { get; set; }
    public string Method { get; set; } = "";
    public JsonElement Params { get; set; }
}

public sealed class Response
{
    public long Id { get; set; }
    public JsonElement? Result { get; set; }
    public string? Error { get; set; }
}

/// <summary>Server-pushed line: <c>{"event":"state","data":{...}}</c>.</summary>
public sealed class EventMessage
{
    public string Event { get; set; } = "";
    public JsonElement Data { get; set; }
}

public sealed class Status
{
    public string State { get; set; } = "stopped";
    public string Detail { get; set; } = "";
    public int? DelayMs { get; set; }
    public string? Mode { get; set; }
    public ushort? ProxyPort { get; set; }
    public string? ActiveProfileId { get; set; }
    public string? Warning { get; set; }
    public bool TcpOnly { get; set; }
    public string? Engine { get; set; }
    public bool KillSwitchBlocking { get; set; }

    [JsonIgnore]
    public bool IsActive => State is "running" or "starting" or "reconnecting";

    [JsonIgnore]
    public string Label => State switch
    {
        "stopped" => Strings.T("state_stopped"),
        "starting" => Strings.T("state_starting"),
        "running" => Strings.T("state_running"),
        "reconnecting" => Strings.T("state_reconnecting"),
        "failed" => Strings.T("state_failed"),
        _ => State,
    };
}

public sealed class Traffic
{
    public ulong UpBps { get; set; }
    public ulong DownBps { get; set; }
    public ulong UpTotal { get; set; }
    public ulong DownTotal { get; set; }
}

public sealed class ProfileSummary : INotifyPropertyChanged
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Server { get; set; } = "";
    public ushort Port { get; set; }
    public string Protocol { get; set; } = "";
    public string? Group { get; set; }
    public bool TcpOnly { get; set; }
    public string? Engine { get; set; }

    [JsonIgnore]
    public string Endpoint => Server.Length == 0 ? "" : $"{Server}:{Port}";

    [JsonIgnore]
    public string Display => Id == "__auto__"
        ? Name
        : string.IsNullOrEmpty(Group)
            ? $"{Name} — {Protocol} — {Endpoint}"
            : $"[{Group}] {Name} — {Protocol} — {Endpoint}";

    [JsonIgnore]
    public string GroupLabel => string.IsNullOrEmpty(Group) ? "" : Group;

    [JsonIgnore]
    public bool HasEngineBadge => !string.IsNullOrEmpty(Engine) && !string.Equals(Engine, "sing-box", StringComparison.OrdinalIgnoreCase);

    [JsonIgnore]
    public string EngineBadge => HasEngineBadge ? Strings.EngineLabel(Engine) : "";

    [JsonIgnore]
    public Visibility EngineBadgeVisibility => HasEngineBadge ? Visibility.Visible : Visibility.Collapsed;

    [JsonIgnore]
    public Visibility TcpOnlyVisibility => TcpOnly ? Visibility.Visible : Visibility.Collapsed;

    [JsonIgnore]
    public string TcpOnlyLabel => Strings.T("tcp_only_badge");

    private string _pingText = "";
    /// <summary>Filled in by <c>profiles.ping</c>; empty until then.</summary>
    [JsonIgnore]
    public string PingText
    {
        get => _pingText;
        set
        {
            if (_pingText == value) return;
            _pingText = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(PingText)));
        }
    }

    [JsonIgnore]
    public int? LatencyMs { get; set; }

    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed class ImportResult
{
    public List<string> Added { get; set; } = [];
    public List<string> Errors { get; set; } = [];
    public int Duplicates { get; set; }
}

public sealed class ExportResult
{
    public string Link { get; set; } = "";
}

public sealed class PingEntry
{
    public string Id { get; set; } = "";
    public int? Ms { get; set; }
    public string? Error { get; set; }
}

public sealed class IdParams
{
    public string Id { get; set; } = "";
}

public sealed class ApplyResult
{
    public string Applied { get; set; } = "next_connect";

    public string Describe(string? action = null)
    {
        var label = action ?? Strings.T("wire_action_saved");
        return Applied switch
        {
            "live" => string.Format(Strings.T("wire_applied_live"), label),
            "restarting" => string.Format(Strings.T("wire_applying_auto"), label),
            _ => string.Format(Strings.T("wire_apply_next_connect"), label),
        };
    }
}

public sealed class RoutingProfile
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public SplitTunnel Split { get; set; } = new();

    public override string ToString() => Name;
}

public sealed class RoutingSet
{
    public List<RoutingProfile> Routing { get; set; } = [];
    public string? Active { get; set; }
}

public sealed class SplitTunnel
{
    public SplitMode Mode { get; set; }
    public List<AppMatch> Apps { get; set; } = [];
    public List<string> Ips { get; set; } = [];
    public List<DomainMatch> Domains { get; set; } = [];
    public List<string> Geoip { get; set; } = [];
    public List<string> Geosite { get; set; } = [];
}

/// <summary>Serde writes the variant names, so they are pinned (never numeric).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<SplitMode>))]
public enum SplitMode
{
    Off,
    Include,
    Exclude,
}

/// <summary>
/// <c>AppMatch</c> is an externally tagged Rust enum: <c>{"Path":"C:\\app.exe"}</c> or
/// <c>{"Name":"app.exe"}</c>. Exactly one field is ever set, which reproduces that shape.
/// </summary>
public sealed class AppMatch
{
    [JsonPropertyName("Path")]
    public string? Path { get; set; }

    [JsonPropertyName("Name")]
    public string? Name { get; set; }

    [JsonIgnore]
    public string Value => Path ?? Name ?? "";

    public override string ToString() => Path is not null ? $"path:{Path}" : $"name:{Name}";
}

/// <summary>Externally tagged <c>DomainMatch</c>, same trick as <see cref="AppMatch"/>.</summary>
public sealed class DomainMatch
{
    [JsonPropertyName("Exact")]
    public string? Exact { get; set; }

    [JsonPropertyName("Suffix")]
    public string? Suffix { get; set; }

    [JsonPropertyName("Keyword")]
    public string? Keyword { get; set; }

    [JsonPropertyName("Regex")]
    public string? Regex { get; set; }

    [JsonIgnore]
    public string Value => Exact ?? Suffix ?? Keyword ?? Regex ?? "";

    [JsonIgnore]
    public string Kind => Exact is not null ? "exact" : Suffix is not null ? "suffix" : Keyword is not null ? "keyword" : "regex";

    public override string ToString() => $"{Kind}:{Value}";
}

public sealed class SubscriptionSummary
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public ulong? LastUpdatedUnix { get; set; }
    public string? LastError { get; set; }
    public int ProfileCount { get; set; }
    public string? UserAgent { get; set; }

    [JsonIgnore]
    public string Updated => LastUpdatedUnix is { } u
        ? DateTimeOffset.FromUnixTimeSeconds((long)u).LocalDateTime.ToString("g")
        : Strings.T("wire_never");

    [JsonIgnore]
    public string Summary => string.IsNullOrEmpty(UserAgent)
        ? string.Format(Strings.T("wire_sub_summary"), Host, ProfileCount, Updated)
        : string.Format(Strings.T("wire_sub_summary_ua"), Host, ProfileCount, UserAgent, Updated);
}

public sealed class RefreshItem
{
    public string Id { get; set; } = "";
    public int Profiles { get; set; }
    public string? Error { get; set; }
}

public sealed class Settings
{
    public bool KillSwitch { get; set; }
    public bool AllowLan { get; set; }
    public string RemoteDns { get; set; } = "https://1.1.1.1/dns-query";
    public string? LocalDns { get; set; }
    public string? GeoipUrl { get; set; }
    public string? GeositeUrl { get; set; }
    public bool AutoConnect { get; set; }
    public ushort? ProxyPort { get; set; }
    public string? LastProfileId { get; set; }
    public string? LastMode { get; set; }
    public string? TunStack { get; set; }
    public bool TunIpv6 { get; set; }
}

public sealed class ConnectionInfo
{
    public string Id { get; set; } = "";
    public string Host { get; set; } = "";
    public string DstIp { get; set; } = "";
    public string DstPort { get; set; } = "";
    public string Network { get; set; } = "";
    public string Process { get; set; } = "";
    public string Rule { get; set; } = "";
    public List<string> Chains { get; set; } = [];
    public ulong Upload { get; set; }
    public ulong Download { get; set; }

    [JsonIgnore]
    public string ProcessDisplay => string.IsNullOrEmpty(Process) ? "—" : Path.GetFileName(Process);

    [JsonIgnore]
    public string Destination => $"{(string.IsNullOrEmpty(Host) ? DstIp : Host)}:{DstPort}";

    [JsonIgnore]
    public string RouteDisplay => Chains.Count == 0 ? Rule : $"{Rule} → {string.Join(" → ", Chains)}";

    [JsonIgnore]
    public string TrafficDisplay => $"↑ {Format.Bytes(Upload)}  ↓ {Format.Bytes(Download)}";
}

public sealed class LogEntry
{
    public string Ts { get; set; } = "";
    public string Level { get; set; } = "";
    public string Source { get; set; } = "";
    public string Message { get; set; } = "";

    [JsonIgnore]
    public string Formatted => $"{Ts} [{Level}] [{Source}] {Message}";
}
