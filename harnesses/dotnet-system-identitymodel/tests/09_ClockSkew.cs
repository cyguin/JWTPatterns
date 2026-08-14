using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class ClockSkewTest
{
    [Fact]
    public async Task TestClockSkew()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "clock_skew.json")));

        var rsaPubPem = File.ReadAllText(Path.Combine(root, "fixtures", "keys", "rsa_public.pem"));
        var rsa = RSA.Create();
        rsa.ImportFromPem(rsaPubPem);
        var key = new RsaSecurityKey(rsa);
        var handler = new JsonWebTokenHandler();

        var tokenEntries = corpus["tokens"].EnumerateObject().ToArray();
        var results = new List<Dictionary<string, string>>();

        // Test with default ClockSkew (5 minutes)
        var defaultParams = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = key,
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true
        };

        foreach (var entry in tokenEntries)
        {
            var name = entry.Name;
            var tokenStr = entry.Value.GetString();
            var result = await handler.ValidateTokenAsync(tokenStr, defaultParams);
            if (result.IsValid)
                results.Add(new Dictionary<string, string> { ["name"] = name, ["config"] = "default", ["result"] = "ACCEPTED" });
            else
                results.Add(new Dictionary<string, string> { ["name"] = name, ["config"] = "default", ["result"] = "REJECTED", ["error"] = result.Exception?.Message ?? "" });
        }

        // Test with ClockSkew = 0
        var strictParams = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = key,
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };

        foreach (var entry in tokenEntries)
        {
            var name = entry.Name;
            var tokenStr = entry.Value.GetString();
            var result = await handler.ValidateTokenAsync(tokenStr, strictParams);
            if (result.IsValid)
                results.Add(new Dictionary<string, string> { ["name"] = name, ["config"] = "strict (ClockSkew=0)", ["result"] = "ACCEPTED" });
            else
                results.Add(new Dictionary<string, string> { ["name"] = name, ["config"] = "strict (ClockSkew=0)", ["result"] = "REJECTED", ["error"] = result.Exception?.Message ?? "" });
        }

        var notes = string.Join("; ", results.Select(r =>
            $"{r["name"]} ({r["config"]}): {r["result"]}" + (r.ContainsKey("error") && !string.IsNullOrEmpty(r["error"]) ? $" ({r["error"]})" : "")));
        var hasRejected = results.Any(r => r["result"] == "REJECTED");
        ResultWriter.Write("clock_skew", hasRejected ? "SAFE" : "VULNERABLE",
            $"Microsoft.IdentityModel clock skew behavior (default ClockSkew=5min): {notes}",
            "harnesses/dotnet-system-identitymodel/tests/09_ClockSkew.cs");
    }
}
