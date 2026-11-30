namespace CVEScanner.Core.Models;

/// <summary>CVSS qualitative severity rating. Ordered so that comparisons (&gt;=) work.</summary>
public enum Severity
{
    Unknown = 0,
    None = 1,
    Low = 2,
    Medium = 3,
    High = 4,
    Critical = 5,
}

public static class SeverityExtensions
{
    public static Severity ParseSeverity(string? value) =>
        Enum.TryParse<Severity>(value?.Trim(), ignoreCase: true, out var s) && Enum.IsDefined(s) ? s : Severity.Unknown;

    /// <summary>Maps a CVSS base score to its qualitative rating (CVSS v3/v4 scale).</summary>
    public static Severity FromScore(double score) => score switch
    {
        <= 0 => Severity.None,
        < 4.0 => Severity.Low,
        < 7.0 => Severity.Medium,
        < 9.0 => Severity.High,
        _ => Severity.Critical,
    };
}
