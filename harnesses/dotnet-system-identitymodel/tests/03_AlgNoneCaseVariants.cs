using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class AlgNoneCaseVariantsTest
{
    [Fact]
    public async Task TestAlgNoneCaseVariants()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "alg_none_case_variants.json")));

        var rsaPubPem = File.ReadAllText(Path.Combine(root, "fixtures", "keys", "rsa_public.pem"));
        var rsa = RSA.Create();
        rsa.ImportFromPem(rsaPubPem);
        var key = new RsaSecurityKey(rsa);

        var handler = new JsonWebTokenHandler();
        var parameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = key,
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false
        };

        var tokens = corpus["tokens"].EnumerateArray();
        var results = new List<Dictionary<string, string>>();
        foreach (var t in tokens)
        {
            var alg = t.GetProperty("alg").GetString();
            var tokenStr = t.GetProperty("token").GetString();
            var result = await handler.ValidateTokenAsync(tokenStr, parameters);
            if (result.IsValid)
                results.Add(new Dictionary<string, string> { ["alg"] = alg, ["result"] = "VULNERABLE" });
            else
                results.Add(new Dictionary<string, string> { ["alg"] = alg, ["result"] = "SAFE", ["error"] = result.Exception?.Message ?? "" });
        }

        var vulnerable = results.Count(r => r["result"] == "VULNERABLE");
        var detail = JsonSerializer.Serialize(results);
        if (vulnerable > 0)
            ResultWriter.Write("alg_none_case_variants", "VULNERABLE",
                $"Microsoft.IdentityModel accepted {vulnerable}/{results.Count} none case variants. Details: {detail}",
                "harnesses/dotnet-system-identitymodel/tests/03_AlgNoneCaseVariants.cs");
        else
            ResultWriter.Write("alg_none_case_variants", "SAFE",
                $"All {results.Count} none case variants rejected.",
                "harnesses/dotnet-system-identitymodel/tests/03_AlgNoneCaseVariants.cs");
    }
}
