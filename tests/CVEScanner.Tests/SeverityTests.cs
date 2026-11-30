using CVEScanner.Core.Models;

namespace CVEScanner.Tests;

public class SeverityTests
{
    [Theory]
    [InlineData(0.0, Severity.None)]
    [InlineData(3.9, Severity.Low)]
    [InlineData(4.0, Severity.Medium)]
    [InlineData(6.9, Severity.Medium)]
    [InlineData(7.0, Severity.High)]
    [InlineData(8.9, Severity.High)]
    [InlineData(9.0, Severity.Critical)]
    [InlineData(10.0, Severity.Critical)]
    public void Maps_score_to_rating(double score, Severity expected) =>
        Assert.Equal(expected, SeverityExtensions.FromScore(score));

    [Theory]
    [InlineData("High", Severity.High)]
    [InlineData("CRITICAL", Severity.Critical)]
    [InlineData(" medium ", Severity.Medium)]
    [InlineData("bogus", Severity.Unknown)]
    [InlineData("42", Severity.Unknown)]
    [InlineData(null, Severity.Unknown)]
    public void Parses_names_case_insensitively(string? value, Severity expected) =>
        Assert.Equal(expected, SeverityExtensions.ParseSeverity(value));
}
