using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class CritUnknownTest
{
    [Fact]
    public async Task TestCritUnknown()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "crit_unknown.json")));

        var token = corpus["token"].GetString();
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

        var result = await handler.ValidateTokenAsync(token, parameters);
        if (result.IsValid)
        {
            ResultWriter.Write("crit_unknown", "VULNERABLE",
                "Microsoft.IdentityModel accepted token with crit header without validating critical extensions",
                "harnesses/dotnet-system-identitymodel/tests/08_CritUnknown.cs");
        }
        else
        {
            var ex = result.Exception?.Message ?? "validation failed";
            ResultWriter.Write("crit_unknown", "SAFE",
                $"Microsoft.IdentityModel rejected token with crit header: {ex}",
                "harnesses/dotnet-system-identitymodel/tests/08_CritUnknown.cs");
        }
    }
}
