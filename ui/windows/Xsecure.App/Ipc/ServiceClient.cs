// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.UI.Dispatching;
using Microsoft.Win32.SafeHandles;

namespace Xsecure.App.Ipc;

/// <summary>
/// Long-lived client for the xsecure service pipe: one connection, requests correlated by id,
/// and the <c>state</c> / <c>traffic</c> events the service pushes on the same connection.
/// Reconnects every two seconds while the service is absent, so the UI can start first.
/// </summary>
public sealed class ServiceClient
{
    private const string PipePath = @"\\.\pipe\xsecure";
    private static readonly TimeSpan ReconnectDelay = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan SlowCallTimeout = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan HelloTimeout = TimeSpan.FromSeconds(10);
    private static readonly HashSet<string> SlowMethods = new() { "connect", "subscriptions.refresh", "profiles.import" };
    private const string ServiceExeName = "xsecure-service.exe";

    public static ServiceClient Instance { get; } = new();

    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<long, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly object _gate = new();

    private NamedPipeClientStream? _pipe;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private DispatcherQueue? _ui;
    private long _nextId;
    private volatile bool _connected;
    private string? _lastConnectError;

    /// <summary>Raised on the UI thread.</summary>
    public event Action<Status>? StatusChanged;

    /// <summary>Raised on the UI thread.</summary>
    public event Action<Traffic>? TrafficChanged;

    /// <summary>Raised on the UI thread: the pipe came up or went away.</summary>
    public event Action<bool>? ConnectionChanged;

    /// <summary>Raised on the UI thread when the service or engine emits a log line.</summary>
    public event Action<LogEntry>? LogReceived;

    /// <summary>Raised on the UI thread when routing rules or the active routing profile change.</summary>
    public event Action? RoutingChanged;

    /// <summary>Latest <c>state</c> seen, or the last <c>status</c> result.</summary>
    public Status? LastStatus { get; private set; }

    /// <summary>Core service version reported by the <c>hello</c> handshake.</summary>
    public string? ServiceVersion { get; private set; }

    public bool IsConnected => _connected;

    /// <summary>Starts the background connect/read loop. Safe to call more than once.</summary>
    public void Start()
    {
        lock (_gate)
        {
            if (_loop is not null) return;
            Log.Info("service client connect loop starting");
            _ui = DispatcherQueue.GetForCurrentThread();
            _cts = new CancellationTokenSource();
            var ct = _cts.Token;
            _loop = Task.Run(() => RunAsync(ct));
        }
    }

    private async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var pipe = await OpenAsync(ct).ConfigureAwait(false);
                var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 64 * 1024, true);
                lock (_gate) _pipe = pipe;
                using (var helloCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    helloCts.CancelAfter(HelloTimeout);
                    try
                    {
                        await ExchangeOnceAsync(pipe, reader, "hello", new { protocol_version = 1 }, helloCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        throw new TimeoutException("service did not answer hello within 10 s");
                    }
                }
                _lastConnectError = null;
                Log.Info("connected to the service (hello accepted)");
                SetConnected(true);
                // The service sends no state on hello and pushes only on change, so after a restart
                // the UI would sit on "Service not running" forever: read the status once instead.
                var reading = ReadLoopAsync(reader, ct);
                await RefreshStatusAsync().ConfigureAwait(false);
                await reading.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                // Service absent or went away: record the reason once, then retry quietly.
                if (_lastConnectError != ex.Message)
                {
                    _lastConnectError = ex.Message;
                    Log.Warn("service connection unavailable, retrying every 2 s", ex);
                }
            }
            finally
            {
                var wasConnected = _connected;
                ServiceVersion = null;
                ClosePipe();
                SetConnected(false);
                FailPending();
                if (wasConnected) Log.Warn("service connection closed");
            }

            try
            {
                await Task.Delay(ReconnectDelay, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task ReadLoopAsync(StreamReader reader, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false)
                       ?? throw new IOException("service closed the connection");
            if (line.Length == 0) continue;
            try
            {
                Dispatch(line);
            }
            catch (Exception ex)
            {
                // One bad message must not tear down the connection; log the type only, never the line.
                Log.Warn($"dropped a malformed service message ({ex.GetType().Name})");
            }
        }
    }

    private void Dispatch(string line)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(line);
        }
        catch (JsonException)
        {
            return;
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.TryGetProperty("event", out var name))
            {
                if (name.GetString() is not { } evt) return;
                var data = root.GetProperty("data");
                if (evt == "state")
                {
                    if (data.Deserialize<Status>(Wire.Options) is { } st) SetStatus(st);
                }
                else if (evt == "traffic")
                {
                    if (data.Deserialize<Traffic>(Wire.Options) is { } t) Post(() => TrafficChanged?.Invoke(t));
                }
                else if (evt == "log")
                {
                    if (data.Deserialize<LogEntry>(Wire.Options) is { } log) Post(() => LogReceived?.Invoke(log));
                }
                else if (evt == "routing")
                {
                    Post(() => RoutingChanged?.Invoke());
                }
                return;
            }

            if (!root.TryGetProperty("id", out var rid) || !_pending.TryRemove(rid.GetInt64(), out var tcs)) return;

            if (root.TryGetProperty("error", out var err) && err.ValueKind == JsonValueKind.String)
                tcs.SetException(new IOException(err.GetString()));
            else if (root.TryGetProperty("result", out var result))
                tcs.SetResult(result.Clone());
            else
                tcs.SetResult(default);
        }
    }

    /// <summary>
    /// Reads the status once and publishes it like a <c>state</c> event, so every page updates
    /// after the service (re)appears instead of keeping what it showed before the connection.
    /// </summary>
    private async Task RefreshStatusAsync()
    {
        try
        {
            var status = await CallAsync<Status>("status").ConfigureAwait(false);
            SetStatus(status);
            Log.Info($"service status after connecting: {status.State}");
        }
        catch (Exception ex)
        {
            // A status that cannot be read must not drop the connection; the loop retries on its own.
            Log.Warn("could not read the status after connecting", ex);
        }
    }

    private void SetStatus(Status st)
    {
        LastStatus = st;
        Post(() => StatusChanged?.Invoke(st));
    }

    /// <summary>Sends one request and waits for its response.</summary>
    public async Task<JsonElement> CallAsync(string method, object? parameters = null, TimeSpan? timeout = null)
    {
        var pipe = _pipe ?? throw new IOException("service not connected");
        if (!_connected) throw new IOException("service not connected");

        var id = Interlocked.Increment(ref _nextId);
        var tcs = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;
        var limit = timeout ?? (SlowMethods.Contains(method) ? SlowCallTimeout : CallTimeout);
        var started = Stopwatch.StartNew();
        try
        {
            using (var writeCts = new CancellationTokenSource(limit))
            {
                try
                {
                    await WriteLineAsync(pipe, id, method, parameters, writeCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (writeCts.IsCancellationRequested)
                {
                    // A wedged pipe keeps the write lock held; drop the connection so the loop reconnects.
                    ClosePipe();
                    throw new TimeoutException($"{method} could not be written to the service within {limit.TotalSeconds:0}s");
                }
            }
            var result = await tcs.Task.WaitAsync(limit).ConfigureAwait(false);
            // Only slow calls are worth a line; every call would bury the interesting ones.
            if (started.ElapsedMilliseconds >= 250)
                Log.Info($"{method} answered in {started.ElapsedMilliseconds} ms");
            return result;
        }
        catch (TimeoutException)
        {
            _pending.TryRemove(id, out _);
            Log.Error($"{method} timed out after {limit.TotalSeconds:0}s with no answer from the service");
            throw;
        }
        catch (Exception ex)
        {
            _pending.TryRemove(id, out _);
            Log.Warn($"{method} failed after {started.ElapsedMilliseconds} ms", ex);
            throw;
        }
    }

    /// <summary>
    /// Current status, also recorded as <see cref="LastStatus"/>: a plain <c>status</c> call does
    /// not update it, and callers that branch on the status must not read a stale or empty cache.
    /// </summary>
    public async Task<Status> StatusAsync()
    {
        var status = await CallAsync<Status>("status").ConfigureAwait(false);
        LastStatus = status;
        return status;
    }

    public async Task<T> CallAsync<T>(string method, object? parameters = null, TimeSpan? timeout = null)
    {
        var element = await CallAsync(method, parameters, timeout).ConfigureAwait(false);
        if (element.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            throw new IOException("service returned an empty result");
        return element.Deserialize<T>(Wire.Options) ?? throw new IOException("service returned an empty result");
    }

    /// <summary>Polls until the pipe is up, for callers that cannot wait on an event.</summary>
    public async Task<bool> WaitForConnectAsync(TimeSpan timeout)
    {
        var deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (!_connected && Environment.TickCount64 < deadline) await Task.Delay(50).ConfigureAwait(false);
        return _connected;
    }

    /// <summary>hello + status, for the headless <c>--selftest</c>. Text is the state.</summary>
    public async Task<(bool Ok, string Text)> QueryAsync()
    {
        try
        {
            Start();
            if (!await WaitForConnectAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false))
                return (false, "service not running");

            var st = await CallAsync<Status>("status").ConfigureAwait(false);
            if (!st.IsActive && st.Detail.Length == 0 && st.State == "stopped")
            {
                LastStatus = st;
                return (true, "stopped");
            }
            LastStatus = st;
            return (true, string.IsNullOrEmpty(st.Detail) ? $"state={st.State}" : $"state={st.State} detail={st.Detail}");
        }
        catch (Exception ex)
        {
            return (false, "error: " + ex.Message);
        }
    }

    private async Task ExchangeOnceAsync(Stream pipe, StreamReader reader, string method, object? parameters, CancellationToken ct)
    {
        var id = Interlocked.Increment(ref _nextId);
        await WriteLineAsync(pipe, id, method, parameters, ct).ConfigureAwait(false);
        while (true)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false)
                       ?? throw new IOException("service closed the connection");
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (!root.TryGetProperty("id", out var rid) || rid.GetInt64() != id) continue;
            if (root.TryGetProperty("error", out var err) && err.ValueKind == JsonValueKind.String)
                throw new IOException(err.GetString());
            if (method == "hello" &&
                root.TryGetProperty("result", out var res) &&
                res.ValueKind == JsonValueKind.Object &&
                res.TryGetProperty("service_version", out var sv) &&
                sv.ValueKind == JsonValueKind.String)
            {
                ServiceVersion = sv.GetString();
            }
            return;
        }
    }

    private async Task WriteLineAsync(Stream pipe, long id, string method, object? parameters, CancellationToken ct)
    {
        var request = new Request
        {
            Id = id,
            Method = method,
            Params = JsonSerializer.SerializeToElement(parameters ?? new Empty(), Wire.Options),
        };
        var body = JsonSerializer.SerializeToUtf8Bytes(request, Wire.Options);
        var line = new byte[body.Length + 1];
        body.CopyTo(line, 0);
        line[^1] = (byte)'\n';

        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await pipe.WriteAsync(line, ct).ConfigureAwait(false);
            await pipe.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private void SetConnected(bool value)
    {
        if (_connected == value) return;
        _connected = value;
        Post(() => ConnectionChanged?.Invoke(value));
    }

    private void FailPending()
    {
        var failed = 0;
        foreach (var id in _pending.Keys)
        {
            if (_pending.TryRemove(id, out var tcs))
            {
                failed++;
                tcs.TrySetException(new IOException("service disconnected"));
            }
        }

        if (failed > 0) Log.Warn($"{failed} pending request(s) failed because the service went away");
    }

    private void ClosePipe()
    {
        NamedPipeClientStream? pipe;
        lock (_gate)
        {
            pipe = _pipe;
            _pipe = null;
        }

        try
        {
            pipe?.Dispose();
        }
        catch (IOException)
        {
            // Already broken; nothing to close.
        }
    }

    private void Post(Action action)
    {
        if (_ui is null || _ui.HasThreadAccess)
        {
            action();
            return;
        }

        _ui.TryEnqueue(() => action());
    }

    private static async Task<NamedPipeClientStream> OpenAsync(CancellationToken ct)
    {
        var deadline = Environment.TickCount64 + 2000;
        while (true)
        {
            // NamedPipeClientStream has no ctor taking PipeAccessRights on net8, so open with
            // CreateFile and exactly FILE_READ_DATA | FILE_WRITE_DATA: the pipe ACL denies
            // FILE_APPEND_DATA, which GENERIC_WRITE includes.
            var handle = CreateFileW(PipePath, 0x3, 0, 0, 3, 0x40000000 /* FILE_FLAG_OVERLAPPED */, 0);
            if (!handle.IsInvalid)
            {
                var pipe = new NamedPipeClientStream(PipeDirection.InOut, true, true, handle);
                // Refuse a same-named pipe created by another process (e.g. while the service is stopped).
                if (!IsServicePipeServer(pipe.SafePipeHandle))
                {
                    pipe.Dispose();
                    throw new IOException("pipe server is not a trusted " + ServiceExeName);
                }
                return pipe;
            }

            handle.Dispose();
            var error = Marshal.GetLastWin32Error();
            if (error is 2 or 3 /* ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND */ || Environment.TickCount64 > deadline)
                throw new FileNotFoundException("service pipe not found (CreateFile error " + error + ")");

            await Task.Delay(50, ct).ConfigureAwait(false); // ERROR_PIPE_BUSY
        }
    }

    /// <summary>
    /// True only when the pipe's server process is verified as the trusted <c>xsecure</c> service.
    /// <para>
    /// Installed LocalSystem services deny <c>PROCESS_QUERY_LIMITED_INFORMATION</c> to unelevated
    /// interactive processes, so this checks Windows SCM (<see cref="ServiceControl.IsTrustedRunningServicePid"/>,
    /// verifying both the live service PID and trusted binary path) first, and falls back to
    /// <c>OpenProcess</c> + <c>QueryFullProcessImageNameW</c> for non-SCM <c>--console</c> dev runs.
    /// Fails closed on any error.
    /// </para>
    /// </summary>
    private static bool IsServicePipeServer(SafePipeHandle pipe)
    {
        try
        {
            if (!GetNamedPipeServerProcessId(pipe, out var pid) || pid == 0)
            {
                Log.Warn($"pipe trust check failed: GetNamedPipeServerProcessId error {Marshal.GetLastWin32Error()}");
                return false;
            }

            if (ServiceControl.IsTrustedRunningServicePid(pid))
                return true;

            const uint ProcessQueryLimitedInformation = 0x1000;
            var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (process == 0)
            {
                Log.Warn($"pipe trust check rejected pid={pid}: SCM check did not match and OpenProcess failed with Win32 error {Marshal.GetLastWin32Error()}");
                return false;
            }
            try
            {
                var path = new StringBuilder(1024);
                var size = (uint)path.Capacity;
                if (!QueryFullProcessImageNameW(process, 0, path, ref size))
                {
                    Log.Warn($"pipe trust check rejected pid={pid}: QueryFullProcessImageNameW failed with Win32 error {Marshal.GetLastWin32Error()}");
                    return false;
                }
                var imagePath = path.ToString(0, (int)size);
                if (ServiceControl.IsTrustedServicePath(imagePath))
                    return true;

                Log.Warn($"pipe trust check rejected pid={pid}: untrusted image path '{imagePath}'");
                return false;
            }
            finally
            {
                CloseHandle(process);
            }
        }
        catch (Exception ex)
        {
            Log.Warn("pipe trust check failed", ex);
            return false;
        }
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafePipeHandle CreateFileW(string name, uint access, uint share, nint sa, uint disposition, uint flags, nint template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(uint access, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(nint handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(nint process, uint flags, StringBuilder exeName, ref uint size);
}
