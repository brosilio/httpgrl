using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Httpgrl.Modules.Compression;

/// <summary>
/// One-shot gzip for small bodies at level 1, in safe managed code: greedy LZ77 matches coded with deflate's fixed
/// Huffman table (the same scheme as zlib-ng's level 1, <c>deflate_quick</c>), or stored blocks when that would be
/// larger. The point is setup cost: zlib-ng allocates and clears about 256 KiB of state per stream (its hash table has
/// a fixed 64Ki entries), which costs more than compressing a few KiB and pushes the server's working set out of
/// cache. Here the hash table is sized to the input (at most 32 KiB), per thread, and cleared before each use, so the
/// output depends only on the input.
/// </summary>
internal static class QuickGzip
{
    /// <summary>The largest input <see cref="Compress"/> takes: one buffer, every match distance within deflate's 32 KiB window or not.</summary>
    public const int MaxInput = 64 << 10;

    private const int MinMatch = 4, MaxMatch = 258, Window = 32 << 10, MaxHashBits = 13;

    /// <summary>An upper bound on <see cref="Compress"/>'s output for <paramref name="n"/> input bytes.</summary>
    public static int MaxOutput(int n) => 10 + Math.Max(n + n / 8, n + 5 * (n / 65535 + 1)) + 8 + 16;

    /// <summary>Compresses <paramref name="src"/> (at most <see cref="MaxInput"/> bytes) into a complete gzip member; returns its length.</summary>
    public static int Compress(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        if (src.Length > MaxInput) throw new ArgumentOutOfRangeException(nameof(src));
        if (dst.Length < MaxOutput(src.Length)) throw new ArgumentException("destination too small", nameof(dst));
        // RFC 1952 header: deflate, no flags, no mtime, XFL 4 (fastest), OS 3 (Unix), as zlib writes at level 1.
        ReadOnlySpan<byte> header = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 3];
        header.CopyTo(dst);
        int n = 10 + Fixed(src, dst[10..]);
        int stored = src.Length + 5 * Math.Max(1, (src.Length + 65534) / 65535);
        if (n - 10 > stored) n = 10 + Stored(src, dst[10..]);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[n..], Crc32.Compute(src));
        BinaryPrimitives.WriteUInt32LittleEndian(dst[(n + 4)..], (uint)src.Length);
        return n + 8;
    }

    [ThreadStatic] private static int[]? t_head;

    /// <summary>One final fixed-Huffman block. Needs <c>n + n/8 + 16</c> bytes of room (9 bits per literal at worst).</summary>
    private static int Fixed(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        int n = src.Length;
        int bits = Math.Clamp(BitOperations.Log2((uint)Math.Max(n, 1)) - 1, 8, MaxHashBits);
        var head = t_head ??= new int[1 << MaxHashBits];
        var table = head.AsSpan(0, 1 << bits);
        table.Clear(); // entries hold position + 1; 0 is empty
        var w = new BitWriter(dst);
        w.Put(0b011, 3); // BFINAL, BTYPE = 01 (fixed Huffman)
        int i = 0, misses = 0;
        while (i <= n - MinMatch)
        {
            uint v = MemoryMarshal.Read<uint>(src[i..]);
            int h = (int)((v * 2654435761u) >> (32 - bits));
            int cand = table[h] - 1;
            table[h] = i + 1;
            if (cand >= 0 && i - cand <= Window && MemoryMarshal.Read<uint>(src[cand..]) == v)
            {
                int len = MatchLength(src, cand, i, Math.Min(MaxMatch, n - i));
                w.Put(Codes.Length[len] | (Codes.Dist(i - cand, out int dbits) << Codes.LengthBits[len]), Codes.LengthBits[len] + dbits);
                i += len;
                misses = 0;
            }
            else
            {
                // Data that isn't matching: look less often the longer that goes on (as LZ4 does), so incompressible
                // bodies cost little more than copying. Text rarely goes 32 bytes without a match.
                int end = Math.Min(n, i + 1 + (misses++ >> 5));
                for (; i < end; i++) w.Put(Codes.Literal[src[i]]);
            }
        }
        for (; i < n; i++) w.Put(Codes.Literal[src[i]]);
        w.Put(Codes.Literal[256]); // end of block
        return w.Finish();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int MatchLength(ReadOnlySpan<byte> src, int cand, int pos, int max)
    {
        int len = MinMatch;
        if (BitConverter.IsLittleEndian)
        {
            while (len + 8 <= max)
            {
                ulong x = MemoryMarshal.Read<ulong>(src[(cand + len)..]) ^ MemoryMarshal.Read<ulong>(src[(pos + len)..]);
                if (x != 0) return len + (BitOperations.TrailingZeroCount(x) >> 3);
                len += 8;
            }
        }
        while (len < max && src[cand + len] == src[pos + len]) len++;
        return len;
    }

    /// <summary>Stored blocks of up to 65535 bytes, the last one final.</summary>
    private static int Stored(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        int o = 0;
        do
        {
            int k = Math.Min(65535, src.Length);
            dst[o] = (byte)(k == src.Length ? 1 : 0); // BFINAL, BTYPE = 00, padded to the byte
            BinaryPrimitives.WriteUInt16LittleEndian(dst[(o + 1)..], (ushort)k);
            BinaryPrimitives.WriteUInt16LittleEndian(dst[(o + 3)..], (ushort)~k);
            src[..k].CopyTo(dst[(o + 5)..]);
            o += 5 + k;
            src = src[k..];
        } while (!src.IsEmpty);
        return o;
    }

    /// <summary>Deflate's bit order: least significant bit first, Huffman codes pre-reversed in the tables.</summary>
    private ref struct BitWriter(Span<byte> dst)
    {
        private readonly Span<byte> _dst = dst;
        private ulong _buf;
        private int _count, _pos;

        /// <summary>A packed code: bits in the low 24, width in the top 8.</summary>
        public void Put(uint packed) => Put(packed & 0xffffff, (int)(packed >> 24));

        public void Put(uint bits, int n) // n <= 32, and _count < 32 on entry
        {
            _buf |= (ulong)bits << _count;
            _count += n;
            if (_count >= 32)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(_dst[_pos..], (uint)_buf);
                _pos += 4;
                _buf >>= 32;
                _count -= 32;
            }
        }

        public int Finish()
        {
            for (; _count > 0; _count -= 8, _buf >>= 8) _dst[_pos++] = (byte)_buf;
            return _pos;
        }
    }

    /// <summary>The fixed Huffman code (RFC 1951 3.2.6), bit-reversed for <see cref="BitWriter"/>.</summary>
    private static class Codes
    {
        /// <summary>Literal/length symbols, packed for <see cref="BitWriter.Put(uint)"/>.</summary>
        public static readonly uint[] Literal = new uint[288];
        /// <summary>For each match length 3..258: its length code then its extra bits, ready to write.</summary>
        public static readonly uint[] Length = new uint[MaxMatch + 1];
        public static readonly byte[] LengthBits = new byte[MaxMatch + 1];
        private static readonly uint[] DistCode = new uint[30];

        private static ReadOnlySpan<ushort> LengthBase => [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
        private static ReadOnlySpan<byte> LengthExtra => [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];

        static Codes()
        {
            for (int s = 0; s < 288; s++)
            {
                (int code, int bits) = s switch
                {
                    < 144 => (0x30 + s, 8),
                    < 256 => (0x190 + s - 144, 9),
                    < 280 => (s - 256, 7),
                    _ => (0xc0 + s - 280, 8),
                };
                Literal[s] = Reverse((uint)code, bits) | (uint)bits << 24;
            }
            for (int c = 0; c < 29; c++)
            {
                int end = c == 28 ? MaxMatch : LengthBase[c + 1] - 1; // 258 has its own code, 284 stops at 257
                for (int len = LengthBase[c]; len <= end; len++)
                {
                    int s = 257 + c;
                    int bits = (int)(Literal[s] >> 24);
                    Length[len] = (Literal[s] & 0xffffff) | ((uint)(len - LengthBase[c]) << bits);
                    LengthBits[len] = (byte)(bits + LengthExtra[c]);
                }
            }
            for (int c = 0; c < 30; c++) DistCode[c] = Reverse((uint)c, 5);
        }

        /// <summary>A distance (1..32768): its 5-bit code then its extra bits, and their total width.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static uint Dist(int d, out int bits)
        {
            uint x = (uint)d - 1;
            if (x < 4) { bits = 5; return DistCode[x]; }
            int l = BitOperations.Log2(x);           // x in [2^l, 2^(l+1))
            uint half = (x >> (l - 1)) & 1;          // which half of that range
            int extra = l - 1;
            uint code = (uint)(2 * l) + half;
            uint value = x - ((2 + half) << extra);
            bits = 5 + extra;
            return DistCode[code] | (value << 5);
        }

        private static uint Reverse(uint v, int bits)
        {
            uint r = 0;
            for (int i = 0; i < bits; i++) { r = (r << 1) | (v & 1); v >>= 1; }
            return r;
        }
    }
}

/// <summary>
/// CRC-32 (ISO-HDLC, as gzip uses). On x86 it folds 64 bytes at a time with carry-less multiplication (Intel's
/// "Fast CRC Computation Using PCLMULQDQ", with the constants zlib uses); on Arm it uses the CRC32 instructions, which
/// implement this polynomial. Elsewhere, and for the tail, a table sliced by 8.
/// </summary>
internal static class Crc32
{
    private static readonly uint[] Table = Build();

    private static uint[] Build()
    {
        var t = new uint[8 * 256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        for (int i = 0; i < 256; i++)
            for (int s = 1; s < 8; s++) t[s * 256 + i] = (t[(s - 1) * 256 + i] >> 8) ^ t[t[(s - 1) * 256 + i] & 0xff];
        return t;
    }

    public static uint Compute(ReadOnlySpan<byte> data)
    {
        uint c = 0xffffffff;
        if (Pclmulqdq.IsSupported && Sse41.IsSupported && data.Length >= 64)
        {
            int k = data.Length & ~15;
            c = Fold(data[..k], c);
            data = data[k..];
        }
        else if (System.Runtime.Intrinsics.Arm.Crc32.Arm64.IsSupported)
        {
            for (; data.Length >= 8; data = data[8..]) c = System.Runtime.Intrinsics.Arm.Crc32.Arm64.ComputeCrc32(c, BinaryPrimitives.ReadUInt64LittleEndian(data));
        }
        return ~Table8(data, c);
    }

    /// <summary>The table version alone: the fallback, and the reference the tests check the others against.</summary>
    internal static uint ComputeScalar(ReadOnlySpan<byte> data) => ~Table8(data, 0xffffffff);

    private static uint Table8(ReadOnlySpan<byte> data, uint c)
    {
        var t = Table.AsSpan();
        while (data.Length >= 8)
        {
            uint a = BinaryPrimitives.ReadUInt32LittleEndian(data) ^ c, b = BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);
            c = t[7 * 256 + (int)(a & 0xff)] ^ t[6 * 256 + (int)((a >> 8) & 0xff)] ^ t[5 * 256 + (int)((a >> 16) & 0xff)] ^ t[4 * 256 + (int)(a >> 24)]
              ^ t[3 * 256 + (int)(b & 0xff)] ^ t[2 * 256 + (int)((b >> 8) & 0xff)] ^ t[256 + (int)((b >> 16) & 0xff)] ^ t[(int)(b >> 24)];
            data = data[8..];
        }
        foreach (byte x in data) c = t[(int)((c ^ x) & 0xff)] ^ (c >> 8);
        return c;
    }

    /// <summary>Folds a whole number of 16-byte blocks, at least 64 bytes, into the running (inverted) CRC.</summary>
    private static uint Fold(ReadOnlySpan<byte> buf, uint crc)
    {
        static Vector128<ulong> Load(ReadOnlySpan<byte> b) => Vector128.Create(b[..16]).AsUInt64();
        static Vector128<ulong> Step(Vector128<ulong> x, Vector128<ulong> k, Vector128<ulong> next) =>
            Pclmulqdq.CarrylessMultiply(x, k, 0x00) ^ Pclmulqdq.CarrylessMultiply(x, k, 0x11) ^ next;

        var k1k2 = Vector128.Create(0x0154442bd4UL, 0x01c6e41596UL);
        var k3k4 = Vector128.Create(0x01751997d0UL, 0x00ccaa009eUL);
        var k5k0 = Vector128.Create(0x0163cd6124UL, 0UL);
        var poly = Vector128.Create(0x01db710641UL, 0x01f7011641UL);
        var mask = Vector128.Create(0xffffffffu, 0, 0xffffffffu, 0).AsUInt64();

        var x1 = Load(buf) ^ Vector128.CreateScalar(crc).AsUInt64();
        var x2 = Load(buf[16..]);
        var x3 = Load(buf[32..]);
        var x4 = Load(buf[48..]);
        buf = buf[64..];
        for (; buf.Length >= 64; buf = buf[64..])
        {
            x1 = Step(x1, k1k2, Load(buf));
            x2 = Step(x2, k1k2, Load(buf[16..]));
            x3 = Step(x3, k1k2, Load(buf[32..]));
            x4 = Step(x4, k1k2, Load(buf[48..]));
        }
        x1 = Step(x1, k3k4, x2);
        x1 = Step(x1, k3k4, x3);
        x1 = Step(x1, k3k4, x4);
        for (; buf.Length >= 16; buf = buf[16..]) x1 = Step(x1, k3k4, Load(buf));

        // 128 bits to 64, then a Barrett reduction to 32.
        var t = Pclmulqdq.CarrylessMultiply(x1, k3k4, 0x10);
        x1 = Sse2.ShiftRightLogical128BitLane(x1.AsByte(), 8).AsUInt64() ^ t;
        t = Sse2.ShiftRightLogical128BitLane(x1.AsByte(), 4).AsUInt64();
        x1 = Pclmulqdq.CarrylessMultiply(x1 & mask, k5k0, 0x00) ^ t;
        t = Pclmulqdq.CarrylessMultiply(x1 & mask, poly, 0x10) & mask;
        t = Pclmulqdq.CarrylessMultiply(t, poly, 0x00);
        return (x1 ^ t).AsUInt32().GetElement(1);
    }
}

/// <summary>
/// gzip for a response body. At level 1 the body is buffered up to <see cref="QuickGzip.MaxInput"/> and compressed in
/// one go by <see cref="QuickGzip"/> when the response completes. A longer body, a flush (a streaming response), or any
/// other level goes to zlib's <see cref="GZipStream"/>, starting with whatever was buffered.
/// </summary>
internal sealed class GzipEncodeStream(Stream inner, int level) : Stream
{
    private byte[]? _buf;
    private int _len;
    private GZipStream? _zlib;

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        if (_zlib is not null) return _zlib.WriteAsync(data, ct);
        if (level != 1 || _len + data.Length > QuickGzip.MaxInput) return ToZlibThenWrite(data, ct);
        if (_buf is null || _len + data.Length > _buf.Length)
        {
            var b = ArrayPool<byte>.Shared.Rent(Math.Min(QuickGzip.MaxInput, Math.Max(_len + data.Length, Math.Max(8 << 10, 2 * (_buf?.Length ?? 0)))));
            if (_buf is not null) { _buf.AsSpan(0, _len).CopyTo(b); ArrayPool<byte>.Shared.Return(_buf); }
            _buf = b;
        }
        data.Span.CopyTo(_buf.AsSpan(_len));
        _len += data.Length;
        return ValueTask.CompletedTask;
    }

    private async ValueTask ToZlibThenWrite(ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        var z = ToZlib();
        if (_buf is not null)
        {
            await z.WriteAsync(_buf.AsMemory(0, _len), ct).ConfigureAwait(false);
            ReleaseBuffer();
        }
        if (!data.IsEmpty) await z.WriteAsync(data, ct).ConfigureAwait(false);
    }

    private GZipStream ToZlib() => _zlib = new GZipStream(inner, new ZLibCompressionOptions { CompressionLevel = level }, leaveOpen: true);

    public override async Task FlushAsync(CancellationToken ct)
    {
        if (_zlib is null && _len == 0) return; // nothing written yet: nothing to push
        if (_zlib is null) await ToZlibThenWrite(ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
        await _zlib!.FlushAsync(ct).ConfigureAwait(false);
    }

    public override async ValueTask DisposeAsync()
    {
        if (_zlib is null && level != 1) ToZlib(); // an empty body still gets a gzip member
        if (_zlib is not null)
        {
            var z = _zlib;
            _zlib = null;
            await z.DisposeAsync().ConfigureAwait(false);
            return;
        }
        var src = _buf.AsSpan(0, _len);
        var outBuf = ArrayPool<byte>.Shared.Rent(QuickGzip.MaxOutput(_len));
        try
        {
            int n = QuickGzip.Compress(src, outBuf);
            ReleaseBuffer();
            await inner.WriteAsync(outBuf.AsMemory(0, n)).ConfigureAwait(false);
        }
        finally { ArrayPool<byte>.Shared.Return(outBuf); }
    }

    protected override void Dispose(bool disposing)
    {
        // An abandoned response: free the buffer, or zlib's native state (its trailer goes nowhere).
        ReleaseBuffer();
        var z = _zlib;
        _zlib = null;
        z?.Dispose();
        base.Dispose(disposing);
    }

    private void ReleaseBuffer()
    {
        var b = _buf;
        _buf = null;
        _len = 0;
        if (b is not null) ArrayPool<byte>.Shared.Return(b);
    }

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Flush() => FlushAsync().GetAwaiter().GetResult();
    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
