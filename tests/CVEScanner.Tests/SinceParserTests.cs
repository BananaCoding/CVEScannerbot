using CVEScanner.Cli;

namespace CVEScanner.Tests;

public class SinceParserTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 27, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("30m", 0, 0, 30)]
    [InlineData("24h", 1, 0, 0)]
    [InlineData("7d", 7, 0, 0)]
    [InlineData(" 2H ", 0, 2, 0)]
    public void Parses_relative_durations(string input, int days, int hours, int minutes) =>
        Assert.Equal(Now - new TimeSpan(days, hours, minutes, 0), SinceParser.Parse(input, Now));

    [Fact]
    public void Parses_iso_date_as_utc() =>
        Assert.Equal(new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero), SinceParser.Parse("2026-11-01", Now));

    [Fact]
    public void Rejects_garbage() =>
        Assert.Throws<FormatException>(() => SinceParser.Parse("yesterday-ish", Now));
}
