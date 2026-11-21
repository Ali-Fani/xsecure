// SPDX-License-Identifier: MIT

using System.Runtime.InteropServices.WindowsRuntime;
using System.Text;
using Microsoft.UI.Xaml.Media.Imaging;

namespace Xsecure.App;

/// <summary>
/// Self-contained ISO/IEC 18004 byte-mode QR code encoder (Versions 1..20, EC levels M and L).
/// </summary>
internal static class QrCode
{
    private enum EcLevel
    {
        L = 0b01,
        M = 0b00,
    }

    private readonly record struct VersionSpec(
        int Version,
        int EcCodewordsPerBlock,
        int Group1Blocks,
        int Group1DataCodewords,
        int Group2Blocks,
        int Group2DataCodewords)
    {
        public int TotalDataCodewords =>
            (Group1Blocks * Group1DataCodewords) + (Group2Blocks * Group2DataCodewords);
    }

    // ISO/IEC 18004 Table 9 — EC Level M (Versions 1..20)
    private static readonly VersionSpec[] SpecsM =
    [
        new(1,  10,  1, 16,  0,  0),
        new(2,  16,  1, 28,  0,  0),
        new(3,  26,  1, 44,  0,  0),
        new(4,  18,  2, 32,  0,  0),
        new(5,  24,  2, 43,  0,  0),
        new(6,  16,  4, 27,  0,  0),
        new(7,  18,  4, 31,  0,  0),
        new(8,  22,  2, 38,  2, 39),
        new(9,  22,  3, 36,  2, 37),
        new(10, 26,  4, 43,  1, 44),
        new(11, 30,  1, 50,  4, 51),
        new(12, 22,  6, 36,  2, 37),
        new(13, 22,  8, 37,  1, 38),
        new(14, 24,  4, 40,  5, 41),
        new(15, 24,  5, 41,  5, 42),
        new(16, 28,  7, 45,  3, 46),
        new(17, 28, 10, 46,  1, 47),
        new(18, 26,  9, 43,  4, 44),
        new(19, 26,  3, 44, 11, 45),
        new(20, 26,  3, 41, 13, 42),
    ];

    // ISO/IEC 18004 Table 9 — EC Level L (Versions 1..20)
    private static readonly VersionSpec[] SpecsL =
    [
        new(1,   7, 1,  19, 0,   0),
        new(2,  10, 1,  34, 0,   0),
        new(3,  15, 1,  55, 0,   0),
        new(4,  20, 1,  80, 0,   0),
        new(5,  26, 1, 108, 0,   0),
        new(6,  18, 2,  68, 0,   0),
        new(7,  20, 2,  78, 0,   0),
        new(8,  24, 2,  97, 0,   0),
        new(9,  30, 2, 116, 0,   0),
        new(10, 18, 2,  68, 2,  69),
        new(11, 20, 4,  81, 0,   0),
        new(12, 24, 2,  92, 2,  93),
        new(13, 26, 4, 107, 0,   0),
        new(14, 30, 3, 115, 1, 116),
        new(15, 22, 5,  87, 1,  88),
        new(16, 24, 5,  98, 1,  99),
        new(17, 28, 1, 107, 5, 108),
        new(18, 30, 5, 120, 1, 121),
        new(19, 28, 3, 113, 4, 114),
        new(20, 28, 3, 107, 5, 108),
    ];

    // ISO/IEC 18004 Table E.1 — Alignment pattern coordinates (Versions 1..20)
    private static readonly int[][] AlignmentCoords =
    [
        [],
        [6, 18],
        [6, 22],
        [6, 26],
        [6, 30],
        [6, 34],
        [6, 22, 38],
        [6, 24, 42],
        [6, 26, 46],
        [6, 28, 50],
        [6, 30, 54],
        [6, 32, 58],
        [6, 34, 62],
        [6, 26, 46, 66],
        [6, 26, 48, 70],
        [6, 26, 50, 74],
        [6, 30, 54, 78],
        [6, 30, 56, 82],
        [6, 30, 58, 86],
        [6, 34, 62, 90],
    ];

    private static readonly byte[] GfExp = new byte[512];
    private static readonly byte[] GfLog = new byte[256];

    static QrCode()
    {
        int x = 1;
        for (int i = 0; i < 255; i++)
        {
            GfExp[i] = (byte)x;
            GfLog[x] = (byte)i;
            x <<= 1;
            if ((x & 0x100) != 0)
            {
                x ^= 0x11D;
            }
        }
        for (int i = 255; i < 512; i++)
        {
            GfExp[i] = GfExp[i - 255];
        }
    }

    public static WriteableBitmap RenderBitmap(string text, int moduleSize = 6, int quietZone = 4)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (moduleSize <= 0) throw new ArgumentOutOfRangeException(nameof(moduleSize));
        if (quietZone < 0) throw new ArgumentOutOfRangeException(nameof(quietZone));

        var matrix = Encode(text);
        int size = matrix.GetLength(0);
        int pixelSize = (size + (2 * quietZone)) * moduleSize;

        var bitmap = new WriteableBitmap(pixelSize, pixelSize);
        var buffer = new byte[pixelSize * pixelSize * 4];
        // Fill background (light = BGRA 255, 255, 255, 255).
        Array.Fill(buffer, (byte)255);

        int stride = pixelSize * 4;
        for (int r = 0; r < size; r++)
        {
            int pyBase = (r + quietZone) * moduleSize;
            for (int c = 0; c < size; c++)
            {
                if (!matrix[r, c]) continue;

                int pxBase = (c + quietZone) * moduleSize * 4;
                for (int dy = 0; dy < moduleSize; dy++)
                {
                    int rowOffset = ((pyBase + dy) * stride) + pxBase;
                    for (int dx = 0; dx < moduleSize; dx++)
                    {
                        int idx = rowOffset + (dx * 4);
                        buffer[idx] = 0;     // B
                        buffer[idx + 1] = 0; // G
                        buffer[idx + 2] = 0; // R
                        // A is already 255
                    }
                }
            }
        }

        using (var stream = bitmap.PixelBuffer.AsStream())
        {
            stream.Write(buffer, 0, buffer.Length);
        }
        bitmap.Invalidate();
        return bitmap;
    }

    private static bool[,] Encode(string text)
    {
        byte[] payload = Encoding.UTF8.GetBytes(text);
        (VersionSpec spec, EcLevel ecLevel) = SelectVersion(payload.Length);

        byte[] dataCodewords = BuildDataCodewords(payload, spec);
        byte[] finalCodewords = AddErrorCorrectionAndInterleave(dataCodewords, spec);

        int size = 17 + (4 * spec.Version);
        var modules = new bool[size, size];
        var isFunction = new bool[size, size];

        PlaceFunctionPatterns(modules, isFunction, spec.Version);
        PlaceDataBits(modules, isFunction, finalCodewords);

        int bestMask = 0;
        int bestPenalty = int.MaxValue;
        bool[,]? bestMatrix = null;

        for (int mask = 0; mask < 8; mask++)
        {
            var candidate = (bool[,])modules.Clone();
            ApplyMask(candidate, isFunction, mask);
            WriteFormatInfo(candidate, ecLevel, mask);
            int penalty = EvaluatePenalty(candidate);
            if (penalty < bestPenalty)
            {
                bestPenalty = penalty;
                bestMask = mask;
                bestMatrix = candidate;
            }
        }

        return bestMatrix!;
    }

    private static (VersionSpec Spec, EcLevel Level) SelectVersion(int payloadBytes)
    {
        foreach (var spec in SpecsM)
        {
            if (Fits(payloadBytes, spec)) return (spec, EcLevel.M);
        }
        foreach (var spec in SpecsL)
        {
            if (Fits(payloadBytes, spec)) return (spec, EcLevel.L);
        }
        throw new ArgumentException(
            $"Payload is {payloadBytes} UTF-8 bytes, exceeding QR Version 20-L capacity (858 bytes).");
    }

    private static bool Fits(int payloadBytes, VersionSpec spec)
    {
        int countBits = spec.Version <= 9 ? 8 : 16;
        int requiredBits = 4 + countBits + (payloadBytes * 8);
        return requiredBits <= spec.TotalDataCodewords * 8;
    }

    private static byte[] BuildDataCodewords(byte[] payload, VersionSpec spec)
    {
        int totalBits = spec.TotalDataCodewords * 8;
        var bits = new List<bool>(totalBits);

        // Mode indicator: 0100 (Byte)
        AppendBits(bits, 0b0100, 4);

        // Character count indicator
        int countBits = spec.Version <= 9 ? 8 : 16;
        AppendBits(bits, payload.Length, countBits);

        // Payload bytes
        foreach (byte b in payload)
        {
            AppendBits(bits, b, 8);
        }

        // Terminator (up to 4 zero bits)
        int terminator = Math.Min(4, totalBits - bits.Count);
        for (int i = 0; i < terminator; i++)
        {
            bits.Add(false);
        }

        // Pad to byte boundary
        while (bits.Count % 8 != 0)
        {
            bits.Add(false);
        }

        var result = new byte[spec.TotalDataCodewords];
        int byteCount = bits.Count / 8;
        for (int i = 0; i < byteCount; i++)
        {
            byte val = 0;
            for (int b = 0; b < 8; b++)
            {
                if (bits[(i * 8) + b])
                {
                    val |= (byte)(1 << (7 - b));
                }
            }
            result[i] = val;
        }

        // Pad codewords alternating 0xEC, 0x11
        for (int i = byteCount; i < result.Length; i++)
        {
            result[i] = ((i - byteCount) % 2 == 0) ? (byte)0xEC : (byte)0x11;
        }

        return result;
    }

    private static void AppendBits(List<bool> bits, int value, int count)
    {
        for (int i = count - 1; i >= 0; i--)
        {
            bits.Add(((value >> i) & 1) != 0);
        }
    }

    private static byte[] AddErrorCorrectionAndInterleave(byte[] data, VersionSpec spec)
    {
        int totalBlocks = spec.Group1Blocks + spec.Group2Blocks;
        var dataBlocks = new byte[totalBlocks][];
        var ecBlocks = new byte[totalBlocks][];
        byte[] gen = BuildGeneratorPolynomial(spec.EcCodewordsPerBlock);

        int offset = 0;
        for (int i = 0; i < totalBlocks; i++)
        {
            int len = i < spec.Group1Blocks ? spec.Group1DataCodewords : spec.Group2DataCodewords;
            var block = new byte[len];
            Array.Copy(data, offset, block, 0, len);
            offset += len;

            dataBlocks[i] = block;
            ecBlocks[i] = ComputeReedSolomon(block, gen, spec.EcCodewordsPerBlock);
        }

        int maxDataLen = Math.Max(spec.Group1DataCodewords, spec.Group2DataCodewords);
        var interleaved = new List<byte>(data.Length + (totalBlocks * spec.EcCodewordsPerBlock));

        for (int i = 0; i < maxDataLen; i++)
        {
            for (int b = 0; b < totalBlocks; b++)
            {
                if (i < dataBlocks[b].Length)
                {
                    interleaved.Add(dataBlocks[b][i]);
                }
            }
        }

        for (int i = 0; i < spec.EcCodewordsPerBlock; i++)
        {
            for (int b = 0; b < totalBlocks; b++)
            {
                interleaved.Add(ecBlocks[b][i]);
            }
        }

        return [.. interleaved];
    }

    private static byte GfMul(byte a, byte b) =>
        (a == 0 || b == 0) ? (byte)0 : GfExp[GfLog[a] + GfLog[b]];

    private static byte[] BuildGeneratorPolynomial(int degree)
    {
        var poly = new byte[] { 1 };
        for (int i = 0; i < degree; i++)
        {
            var next = new byte[poly.Length + 1];
            byte root = GfExp[i];
            for (int j = 0; j < poly.Length; j++)
            {
                next[j] ^= poly[j];
                next[j + 1] ^= GfMul(poly[j], root);
            }
            poly = next;
        }
        return poly;
    }

    private static byte[] ComputeReedSolomon(byte[] data, byte[] gen, int ecCount)
    {
        var rem = new byte[ecCount];
        foreach (byte d in data)
        {
            byte factor = (byte)(d ^ rem[0]);
            Array.Copy(rem, 1, rem, 0, ecCount - 1);
            rem[ecCount - 1] = 0;
            if (factor != 0)
            {
                for (int j = 0; j < ecCount; j++)
                {
                    rem[j] ^= GfMul(gen[j + 1], factor);
                }
            }
        }
        return rem;
    }

    private static void PlaceFunctionPatterns(bool[,] modules, bool[,] isFunction, int version)
    {
        int size = modules.GetLength(0);

        // Finder patterns + 1-module white separators
        PlaceFinder(modules, isFunction, 0, 0);
        PlaceFinder(modules, isFunction, 0, size - 7);
        PlaceFinder(modules, isFunction, size - 7, 0);

        // Alignment patterns (V2..V20)
        int[] coords = AlignmentCoords[version - 1];
        foreach (int r in coords)
        {
            foreach (int c in coords)
            {
                if ((r <= 8 && c <= 8) ||
                    (r <= 8 && c >= size - 8) ||
                    (r >= size - 8 && c <= 8))
                {
                    continue;
                }
                PlaceAlignment(modules, isFunction, r, c);
            }
        }

        // Timing patterns
        for (int i = 8; i < size - 8; i++)
        {
            bool dark = i % 2 == 0;
            SetFunction(modules, isFunction, 6, i, dark);
            SetFunction(modules, isFunction, i, 6, dark);
        }

        // Dark module
        SetFunction(modules, isFunction, size - 8, 8, true);

        // Reserve format info areas (actual bits written per mask)
        for (int i = 0; i < 9; i++)
        {
            if (i != 6)
            {
                isFunction[8, i] = true;
                isFunction[i, 8] = true;
            }
        }
        for (int i = 0; i < 8; i++)
        {
            isFunction[8, size - 1 - i] = true;
        }
        for (int i = 0; i < 7; i++)
        {
            isFunction[size - 1 - i, 8] = true;
        }

        // Version info (V7..V20)
        if (version >= 7)
        {
            int rem = version << 12;
            for (int i = 17; i >= 12; i--)
            {
                if (((rem >> i) & 1) != 0)
                {
                    rem ^= 0x1F25 << (i - 12);
                }
            }
            int bits = (version << 12) | rem;
            for (int i = 0; i < 18; i++)
            {
                bool dark = ((bits >> i) & 1) != 0;
                int a = size - 11 + (i % 3);
                int b = i / 3;
                SetFunction(modules, isFunction, a, b, dark);
                SetFunction(modules, isFunction, b, a, dark);
            }
        }
    }

    private static void PlaceFinder(bool[,] modules, bool[,] isFunction, int top, int left)
    {
        int size = modules.GetLength(0);
        for (int dr = -1; dr <= 7; dr++)
        {
            int r = top + dr;
            if (r < 0 || r >= size) continue;
            for (int dc = -1; dc <= 7; dc++)
            {
                int c = left + dc;
                if (c < 0 || c >= size) continue;

                bool dark = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 &&
                            (dr == 0 || dr == 6 || dc == 0 || dc == 6 ||
                             (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
                SetFunction(modules, isFunction, r, c, dark);
            }
        }
    }

    private static void PlaceAlignment(bool[,] modules, bool[,] isFunction, int centerR, int centerC)
    {
        for (int dr = -2; dr <= 2; dr++)
        {
            for (int dc = -2; dc <= 2; dc++)
            {
                bool dark = Math.Max(Math.Abs(dr), Math.Abs(dc)) != 1;
                SetFunction(modules, isFunction, centerR + dr, centerC + dc, dark);
            }
        }
    }

    private static void SetFunction(bool[,] modules, bool[,] isFunction, int r, int c, bool dark)
    {
        modules[r, c] = dark;
        isFunction[r, c] = true;
    }

    private static void PlaceDataBits(bool[,] modules, bool[,] isFunction, byte[] codewords)
    {
        int size = modules.GetLength(0);
        int bitIndex = 0;
        int totalBits = codewords.Length * 8;
        bool upward = true;

        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;

            for (int step = 0; step < size; step++)
            {
                int r = upward ? (size - 1 - step) : step;
                for (int dx = 0; dx < 2; dx++)
                {
                    int c = right - dx;
                    if (isFunction[r, c]) continue;

                    bool bit = false;
                    if (bitIndex < totalBits)
                    {
                        bit = ((codewords[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1) != 0;
                        bitIndex++;
                    }
                    modules[r, c] = bit;
                }
            }
            upward = !upward;
        }
    }

    private static void ApplyMask(bool[,] modules, bool[,] isFunction, int mask)
    {
        int size = modules.GetLength(0);
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (isFunction[r, c]) continue;
                bool invert = mask switch
                {
                    0 => (r + c) % 2 == 0,
                    1 => r % 2 == 0,
                    2 => c % 3 == 0,
                    3 => (r + c) % 3 == 0,
                    4 => ((r / 2) + (c / 3)) % 2 == 0,
                    5 => ((r * c) % 2) + ((r * c) % 3) == 0,
                    6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
                    7 => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
                    _ => false,
                };
                if (invert)
                {
                    modules[r, c] = !modules[r, c];
                }
            }
        }
    }

    private static void WriteFormatInfo(bool[,] modules, EcLevel ecLevel, int mask)
    {
        int size = modules.GetLength(0);
        int data = (((int)ecLevel) << 3) | mask;
        int rem = data << 10;
        for (int i = 14; i >= 10; i--)
        {
            if (((rem >> i) & 1) != 0)
            {
                rem ^= 0x537 << (i - 10);
            }
        }
        int bits = ((data << 10) | rem) ^ 0x5412;

        for (int i = 0; i < 15; i++)
        {
            bool dark = ((bits >> i) & 1) != 0;

            // Copy 1 (around top-left finder)
            if (i < 6) modules[8, i] = dark;
            else if (i < 8) modules[8, i + 1] = dark;
            else if (i == 8) modules[7, 8] = dark;
            else modules[14 - i, 8] = dark;

            // Copy 2 (split between bottom-left and top-right)
            if (i < 7) modules[size - 1 - i, 8] = dark;
            else modules[8, size - 15 + i] = dark;
        }
    }

    private static int EvaluatePenalty(bool[,] modules)
    {
        int size = modules.GetLength(0);
        int penalty = 0;

        // N1: 5+ consecutive same-color modules in rows and columns
        for (int r = 0; r < size; r++)
        {
            bool prev = modules[r, 0];
            int run = 1;
            for (int c = 1; c < size; c++)
            {
                if (modules[r, c] == prev)
                {
                    run++;
                }
                else
                {
                    if (run >= 5) penalty += 3 + (run - 5);
                    prev = modules[r, c];
                    run = 1;
                }
            }
            if (run >= 5) penalty += 3 + (run - 5);
        }

        for (int c = 0; c < size; c++)
        {
            bool prev = modules[0, c];
            int run = 1;
            for (int r = 1; r < size; r++)
            {
                if (modules[r, c] == prev)
                {
                    run++;
                }
                else
                {
                    if (run >= 5) penalty += 3 + (run - 5);
                    prev = modules[r, c];
                    run = 1;
                }
            }
            if (run >= 5) penalty += 3 + (run - 5);
        }

        // N2: 2x2 blocks of same color
        for (int r = 0; r < size - 1; r++)
        {
            for (int c = 0; c < size - 1; c++)
            {
                bool color = modules[r, c];
                if (modules[r, c + 1] == color &&
                    modules[r + 1, c] == color &&
                    modules[r + 1, c + 1] == color)
                {
                    penalty += 3;
                }
            }
        }

        // N3: 1:1:3:1:1 finder-like pattern with 4 light modules on either side
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c <= size - 11; c++)
            {
                if (IsFinderLikeRow(modules, r, c)) penalty += 40;
            }
        }
        for (int c = 0; c < size; c++)
        {
            for (int r = 0; r <= size - 11; r++)
            {
                if (IsFinderLikeCol(modules, r, c)) penalty += 40;
            }
        }

        // N4: Balance of dark vs light modules
        int darkCount = 0;
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (modules[r, c]) darkCount++;
            }
        }
        int percent = (darkCount * 100) / (size * size);
        int deviation = Math.Abs(percent - 50) / 5;
        penalty += deviation * 10;

        return penalty;
    }

    private static bool IsFinderLikeRow(bool[,] m, int r, int c)
    {
        bool a = m[r, c] && !m[r, c + 1] && m[r, c + 2] && m[r, c + 3] && m[r, c + 4] && !m[r, c + 5] && m[r, c + 6]
                 && !m[r, c + 7] && !m[r, c + 8] && !m[r, c + 9] && !m[r, c + 10];
        bool b = !m[r, c] && !m[r, c + 1] && !m[r, c + 2] && !m[r, c + 3]
                 && m[r, c + 4] && !m[r, c + 5] && m[r, c + 6] && m[r, c + 7] && m[r, c + 8] && !m[r, c + 9] && m[r, c + 10];
        return a || b;
    }

    private static bool IsFinderLikeCol(bool[,] m, int r, int c)
    {
        bool a = m[r, c] && !m[r + 1, c] && m[r + 2, c] && m[r + 3, c] && m[r + 4, c] && !m[r + 5, c] && m[r + 6, c]
                 && !m[r + 7, c] && !m[r + 8, c] && !m[r + 9, c] && !m[r + 10, c];
        bool b = !m[r, c] && !m[r + 1, c] && !m[r + 2, c] && !m[r + 3, c]
                 && m[r + 4, c] && !m[r + 5, c] && m[r + 6, c] && m[r + 7, c] && m[r + 8, c] && !m[r + 9, c] && m[r + 10, c];
        return a || b;
    }
}
