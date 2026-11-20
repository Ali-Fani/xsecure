// SPDX-License-Identifier: MIT

using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Xsecure.App.Ipc;

/// Tiny client for the xsecure service pipe (newline-delimited JSON).
public static class PipeClient
{
    /// hello + status. Text is the state, or "service not running".
    public static async Task<(bool Ok, string Text)> QueryAsync()
    {
        try
        {
            await using var pipe = await OpenAsync();
            using var r = new StreamReader(pipe, new UTF8Encoding(false));
            await Send(pipe, 1, "hello", "{\"protocol_version\":1}");
            (await ReadResponse(r, 1)).Dispose();
            await Send(pipe, 2, "status", "{}");
            using var doc = await ReadResponse(r, 2);
            return (true, doc.RootElement.GetProperty("result").GetProperty("state").GetString() ?? "unknown");
        }
        catch (FileNotFoundException ex) { return (false, "service not running (" + ex.Message + ")"); }
        catch (Exception ex) { return (false, "error: " + ex.Message); }
    }

    // The .NET ctor taking PipeAccessRights is not available for NamedPipeClientStream in net8, so
    // CreateFile with exactly FILE_READ_DATA | FILE_WRITE_DATA (the pipe ACL denies FILE_APPEND_DATA,
    // which GENERIC_WRITE includes).
    private static async Task<NamedPipeClientStream> OpenAsync()
    {
        var deadline = Environment.TickCount64 + 2000;
        while (true)
        {
            var h = CreateFileW(@"\\.\pipe\xsecure", 0x3, 0, 0, 3, 0x40000000 /* FILE_FLAG_OVERLAPPED */, 0);
            if (!h.IsInvalid) return new NamedPipeClientStream(PipeDirection.InOut, true, true, h);
            var err = Marshal.GetLastWin32Error();
            if (err == 2 || err == 3 || Environment.TickCount64 > deadline) // no such pipe, or gave up
                throw new FileNotFoundException("CreateFile error " + err);
            await Task.Delay(50); // ERROR_PIPE_BUSY
        }
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafePipeHandle CreateFileW(string name, uint access, uint share, nint sa, uint disp, uint flags, nint tmpl);

    private static async Task Send(Stream s, int id, string method, string @params)
    {
        var bytes = Encoding.UTF8.GetBytes($"{{\"id\":{id},\"method\":\"{method}\",\"params\":{@params}}}\n");
        await s.WriteAsync(bytes);
        await s.FlushAsync();
    }

    /// Skips events; throws on an error response.
    private static async Task<JsonDocument> ReadResponse(StreamReader r, int id)
    {
        while (true)
        {
            var line = await r.ReadLineAsync() ?? throw new IOException("service closed the connection");
            var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (root.TryGetProperty("event", out _) || !root.TryGetProperty("id", out var rid) || rid.GetInt32() != id)
            { doc.Dispose(); continue; }
            if (root.TryGetProperty("error", out var err) && err.ValueKind != JsonValueKind.Null)
                throw new IOException(err.ToString());
            return doc;
        }
    }
}
