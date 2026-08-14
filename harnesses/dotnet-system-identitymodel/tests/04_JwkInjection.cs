using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class JwkInjectionTest
{
    [Fact]
    public async Task TestJwkInjection()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "jwk_injection.json")));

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
            ResultWriter.Write("jwk_injection", "VULNERABLE",
                "Microsoft.IdentityModel accepted token with embedded jwk",
                "harnesses/dotnet-system-identitymodel/tests/04_JwkInjection.cs");
        }
        else
        {
            var ex = result.Exception?.Message ?? "validation failed";
            ResultWriter.Write("jwk_injection", "SAFE",
                $"Microsoft.IdentityModel rejected jwk-injected token (ignores jwk, verifies against provided key): {ex}",
                "harnesses/dotnet-system-identitymodel/tests/04_JwkInjection.cs");
        }
    }
}
