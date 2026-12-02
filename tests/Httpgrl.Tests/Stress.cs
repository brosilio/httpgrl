using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using Httpgrl.Core.Http2;

namespace Httpgrl.Tests;

/// <summary>
/// Hostile traffic for <c>scripts/stress.sh</c>: runs alongside a load generator so the profile shows what the
/// defences cost and the load generator shows whether legitimate clients still get served.
///
///   dotnet run -c Release --project tests/Httpgrl.Tests -- --attack http_port tls_port seconds [scale=1] [kinds]
///
/// <c>kinds</c> is a comma-separated subset of the attack names (default: all), to measure what each one costs.
///
/// Attackers connect from 127.0.1.1–127.0.1.64 (a small botnet, so the per-client cap doesn't stop everything at
/// once); legitimate load should come from 127.0.0.1. The TLS port must serve h2 for SNI <c>h2.test</c>.
/// </summary>
internal static class Stress
{
    private static readonly string[] Names = ["slowloris", "churn", "garbage", "oversized", "half-body", "mid-reset", "tls-handshake", "h2-rapid-reset", "h2-ping-flood", "h2-continuation"];
    private static readonly long[] Count = new long[Names.Length];
    private static readonly long[] Refused = new long[Names.Length];

    public static int RunCli(string[] args)
    {
        int port = int.Parse(args[1]), tls = int.Parse(args[2]), seconds = int.Parse(args[3]);
        int scale = args.Length > 4 ? int.Parse(args[4]) : 1;
        var kinds = args.Length > 5 ? args[5].Split(',') : Names;
        foreach (var k in kinds) if (Array.IndexOf(Names, k) < 0) { Console.Error.WriteLine($"attack: unknown kind {k} ({string.Join(", ", Names)})"); return 2; }
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        var workers = new List<Task>();
        // n workers, each starting at most perSecond attacks a second: a fixed rate, so runs before and after a change
        // put the same load on the server (an attack the server makes cheaper doesn't get to send more).
        void Run(int kind, int n, int perSecond, Func<IPAddress, CancellationToken, Task> attack)
        {
            if (Array.IndexOf(kinds, Names[kind]) < 0) return;
            for (int i = 0; i < n * scale; i++)
            {
                var src = IPAddress.Parse($"127.0.1.{1 + (i + kind * 7) % 64}");
                workers.Add(Task.Run(async () =>
                {
                    var paced = Stopwatch.StartNew();
                    for (long started = 0; !stop.IsCancellationRequested; started++)
                    {
                        long due = started * 1000 / perSecond - paced.ElapsedMilliseconds;
                        if (due < -1000) started = paced.ElapsedMilliseconds * perSecond / 1000; // fell behind: don't burst to catch up
                        else if (due > 0) { try { await Task.Delay((int)due, stop.Token); } catch (OperationCanceledException) { return; } }
                        try { await attack(src, stop.Token); Interlocked.Increment(ref Count[kind]); }
                        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
                        catch (Exception e) when (e is SocketException or IOException or AuthenticationException or ObjectDisposedException)
                        {
                            Interlocked.Increment(ref Refused[kind]); // the server refusing or cutting us off is the point
                            try { await Task.Delay(5, stop.Token); } catch (OperationCanceledException) { return; }
                        }
                    }
                }));
            }
        }

        Run(0, 400, 1, (src, ct) => SlowLoris(src, port, ct));    // 400 held open
        Run(1, 4, 200, (src, ct) => Churn(src, port, ct));        // 800/s
        Run(2, 2, 50, (src, ct) => Garbage(src, port, ct));       // up to 100/s
        Run(3, 2, 250, (src, ct) => Oversized(src, port, ct));    // 500/s
        Run(4, 20, 50, (src, ct) => HalfBody(src, port, ct));     // 1000/s
        Run(5, 2, 50, (src, ct) => MidReset(src, port, ct));      // 100/s
        Run(6, 2, 50, (src, ct) => TlsHandshake(src, tls, ct));   // 100/s
        Run(7, 2, 25, (src, ct) => H2Flood(src, tls, 7, ct));     // 50 connections/s, each until GOAWAY
        Run(8, 1, 10, (src, ct) => H2Flood(src, tls, 8, ct));     // 10/s
        Run(9, 1, 25, (src, ct) => H2Flood(src, tls, 9, ct));     // 25/s

        var sw = Stopwatch.StartNew();
        try { Task.WaitAll([.. workers]); } catch (AggregateException) { }
        double secs = sw.Elapsed.TotalSeconds;
        var sb = new StringBuilder($"attack: {secs:F1}s, {workers.Count} attackers\n");
        for (int k = 0; k < Names.Length; k++)
            if (Array.IndexOf(kinds, Names[k]) >= 0) sb.Append($"  {Names[k],-16} {Count[k] / secs,9:F0}/s completed  {Refused[k] / secs,9:F0}/s refused or cut\n");
        Console.Write(sb);
        return 0;
    }

    private static async Task<Socket> Connect(IPAddress src, int port, CancellationToken ct)
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            s.Bind(new IPEndPoint(src, 0));
            await s.ConnectAsync(IPAddress.Loopback, port, ct);
            return s;
        }
        catch { s.Dispose(); throw; }
    }

    private static async Task Drain(Socket s, CancellationToken ct)
    {
        var buf = new byte[16 << 10];
        while (await s.ReceiveAsync(buf, SocketFlags.None, ct) > 0) { }
    }

    /// <summary>A byte a second until <c>client_header_timeout</c> ends it.</summary>
    private static async Task SlowLoris(IPAddress src, int port, CancellationToken ct)
    {
        using var s = await Connect(src, port, ct);
        var head = "GET / HTTP/1.1\r\nHost: t\r\nX-a: "u8.ToArray();
        for (int i = 0; ; i++)
        {
            await s.SendAsync(new[] { i < head.Length ? head[i] : (byte)'a' }, SocketFlags.None, ct);
            await Task.Delay(1000, ct);
        }
    }

    /// <summary>Connect and close: accept-loop and connection-setup cost.</summary>
    private static async Task Churn(IPAddress src, int port, CancellationToken ct)
    {
        using var s = await Connect(src, port, ct);
        s.LingerState = new LingerOption(true, 0);
    }

    private static async Task Garbage(IPAddress src, int port, CancellationToken ct)
    {
        using var s = await Connect(src, port, ct);
        var junk = new byte[Random.Shared.Next(1, 4096)];
        Random.Shared.NextBytes(junk);
        await s.SendAsync(junk, SocketFlags.None, ct);
        await Drain(s, ct);
    }

    private static readonly byte[] Big = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: t\r\nX: " + new string('a', 100_000) + "\r\n\r\n");

    private static async Task Oversized(IPAddress src, int port, CancellationToken ct)
    {
        using var s = await Connect(src, port, ct);
        await s.SendAsync(Big, SocketFlags.None, ct);
        await Drain(s, ct);
    }

    /// <summary>A body promised and never sent, until <c>client_body_timeout</c>.</summary>
    private static async Task HalfBody(IPAddress src, int port, CancellationToken ct)
    {
        using var s = await Connect(src, port, ct);
        await s.SendAsync("POST /proxy/z HTTP/1.1\r\nHost: t\r\nContent-Length: 100000\r\n\r\nabc"u8.ToArray(), SocketFlags.None, ct);
        await Drain(s, ct);
    }

    /// <summary>Start a large compressed download and reset.</summary>
    private static async Task MidReset(IPAddress src, int port, CancellationToken ct)
    {
        using var s = await Connect(src, port, ct);
        await s.SendAsync("GET /big.bin HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n"u8.ToArray(), SocketFlags.None, ct);
        await s.ReceiveAsync(new byte[1024], SocketFlags.None, ct);
        s.LingerState = new LingerOption(true, 0);
    }

    /// <summary>A full TLS handshake, then hang up: the server's most expensive per-connection work.</summary>
    private static async Task TlsHandshake(IPAddress src, int port, CancellationToken ct)
    {
        using var s = await Connect(src, port, ct);
        await using var ssl = new SslStream(new NetworkStream(s, ownsSocket: false), false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "h2.test", ApplicationProtocols = [SslApplicationProtocol.Http2] }, ct);
    }

    /// <summary>HTTP/2 floods, each until the server's GOAWAY: rapid reset (CVE-2023-44487), PING, CONTINUATION.</summary>
    private static async Task H2Flood(IPAddress src, int port, int kind, CancellationToken ct)
    {
        using var s = await Connect(src, port, ct);
        await using var ssl = new SslStream(new NetworkStream(s, ownsSocket: false), false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "h2.test", ApplicationProtocols = [SslApplicationProtocol.Http2] }, ct);
        var reader = Task.Run(async () => { var b = new byte[64 << 10]; try { while (await ssl.ReadAsync(b, ct) > 0) { } } catch { } }, ct);
        var batch = new MemoryStream();
        batch.Write(FrameReader.Preface);
        batch.Write(FrameWriter.Settings());
        var get = new byte[64];
        int len = 0;
        foreach (var (n, v) in new[] { (":method", "GET"), (":scheme", "https"), (":path", "/big.bin"), (":authority", "h2.test") }) HpackEncoder.Encode(ref get, ref len, n, v);
        get = get[..len];
        for (int id = 1; !reader.IsCompleted && id < (1 << 30); id += 2)
        {
            switch (kind)
            {
                case 7:
                    batch.Write(RawH2.Frame(FrameType.Headers, (byte)(FrameFlags.EndHeaders | FrameFlags.EndStream), id, get));
                    batch.Write(FrameWriter.RstStream(id, H2Error.Cancel));
                    break;
                case 8:
                    batch.Write(FrameWriter.Ping(new byte[8], ack: false));
                    break;
                default:
                    if (id == 1) batch.Write(RawH2.Frame(FrameType.Headers, 0, 1, get));
                    else batch.Write(RawH2.Frame(FrameType.Continuation, 0, 1, (byte)'x'));
                    break;
            }
            if (batch.Length > 8 << 10)
            {
                await ssl.WriteAsync(batch.GetBuffer().AsMemory(0, (int)batch.Length), ct);
                batch.SetLength(0);
            }
        }
        await reader;
    }
}
