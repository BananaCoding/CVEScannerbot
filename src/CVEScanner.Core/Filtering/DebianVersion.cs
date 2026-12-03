namespace CVEScanner.Core.Filtering;

/// <summary>
/// Compares apt/dpkg versions ([epoch:]upstream[-revision]) the way dpkg does, so 1.24.0-2ubuntu7.20 &gt; 1.24.0-2ubuntu7.5
/// and 1.0~rc1 &lt; 1.0. https://www.debian.org/doc/debian-policy/ch-controlfields.html#version
/// </summary>
public static class DebianVersion
{
    public static int Compare(string a, string b)
    {
        var (epochA, upA, revA) = Split(a.Trim());
        var (epochB, upB, revB) = Split(b.Trim());
        if (epochA != epochB) return epochA.CompareTo(epochB);
        var c = CompareParts(upA, upB);
        return c != 0 ? c : CompareParts(revA, revB);
    }

    private static (long Epoch, string Upstream, string Revision) Split(string v)
    {
        long epoch = 0;
        var colon = v.IndexOf(':');
        if (colon > 0 && long.TryParse(v[..colon], out var e)) { epoch = e; v = v[(colon + 1)..]; }
        var dash = v.LastIndexOf('-');
        return dash < 0 ? (epoch, v, "") : (epoch, v[..dash], v[(dash + 1)..]);
    }

    /// <summary>dpkg's verrevcmp: alternate non-digit runs (char by char, ~ lowest, letters before symbols) and numbers.</summary>
    private static int CompareParts(string a, string b)
    {
        int i = 0, j = 0;
        while (i < a.Length || j < b.Length)
        {
            while ((i < a.Length && !char.IsAsciiDigit(a[i])) || (j < b.Length && !char.IsAsciiDigit(b[j])))
            {
                var c = Order(a, i) - Order(b, j);
                if (c != 0) return c;
                i++; j++;
            }
            while (i < a.Length && a[i] == '0') i++;
            while (j < b.Length && b[j] == '0') j++;
            var first = 0;
            while (i < a.Length && char.IsAsciiDigit(a[i]) && j < b.Length && char.IsAsciiDigit(b[j]))
            {
                if (first == 0) first = a[i] - b[j];
                i++; j++;
            }
            if (i < a.Length && char.IsAsciiDigit(a[i])) return 1;
            if (j < b.Length && char.IsAsciiDigit(b[j])) return -1;
            if (first != 0) return first;
        }
        return 0;
    }

    private static int Order(string s, int i)
    {
        if (i >= s.Length || char.IsAsciiDigit(s[i])) return 0;
        var c = s[i];
        return c == '~' ? -1 : char.IsAsciiLetter(c) ? c : c + 256;
    }
}
