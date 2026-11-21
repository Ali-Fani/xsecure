// SPDX-License-Identifier: MIT

namespace Xsecure.App;

/// <summary>Human-readable byte and rate formatting for the traffic readouts.</summary>
public static class Format
{
    public static string Rate(ulong bytesPerSecond) => Bytes(bytesPerSecond) + "/s";

    public static string Bytes(ulong bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double value = bytes;
        var unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return unit == 0 ? $"{value:0} {units[unit]}" : $"{value:0.0} {units[unit]}";
    }
}
