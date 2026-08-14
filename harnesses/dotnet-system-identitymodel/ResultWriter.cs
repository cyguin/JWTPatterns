using System.Text.Json;

public static class ResultWriter
{
    private static readonly string ResultsDir = Path.Combine(
        GetRepoRoot(), "results", "tmp", "dotnet-system-identitymodel");

    public static void Write(string variant, string result, string note, string reproducer)
    {
        Directory.CreateDirectory(ResultsDir);
        var entry = new Dictionary<string, string?>
        {
            ["result"] = result,
            ["note"] = note,
            ["reproducer"] = reproducer
        };
        var json = JsonSerializer.Serialize(entry, new JsonSerializerOptions { WriteIndented = true }) + "\n";
        File.WriteAllText(Path.Combine(ResultsDir, $"{variant}.json"), json);
    }

    public static string GetRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        for (int i = 0; i < 6; i++)
            dir = Path.GetDirectoryName(dir);
        return dir;
    }
}
