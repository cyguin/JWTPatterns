using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class KidSqliTest
{
    [Fact]
    public async Task TestKidSqli()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "kid_sqli.json")));

        var token = corpus["token"].GetString();
        var rsaPubPem = File.ReadAllText(Path.Combine(root, "fixtures", "keys", "rsa_public.pem"));

        // Decode the header without validation to capture kid
        var handler = new JsonWebTokenHandler();
        var decoded = handler.ReadJsonWebToken(token);
        var kid = decoded.TryGetHeaderValue<string>("kid", out var kidVal) ? kidVal : "N/A";

        // Now validate
        var rsa = RSA.Create();
        rsa.ImportFromPem(rsaPubPem);
        var key = new RsaSecurityKey(rsa);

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
            ResultWriter.Write("kid_sqli", "SAFE",
                $"Microsoft.IdentityModel verified token with kid='{kid}'. kid is exposed in decoded header but not used for SQL operations.",
                "harnesses/dotnet-system-identitymodel/tests/07_KidSqli.cs");
        }
        else
        {
            var ex = result.Exception?.Message ?? "validation failed";
            ResultWriter.Write("kid_sqli", "SAFE",
                $"Microsoft.IdentityModel rejected kid token: {ex}. kid in header: '{kid}'",
                "harnesses/dotnet-system-identitymodel/tests/07_KidSqli.cs");
        }
    }
}
