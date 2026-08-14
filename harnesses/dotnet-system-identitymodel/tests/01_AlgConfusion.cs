using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class AlgConfusionTest
{
    [Fact]
    public async Task TestAlgConfusion()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "alg_confusion_rs256_hs256.json")));

        var rsaPubPem = corpus["keys"].GetProperty("rsa_public").GetString();
        var forgedToken = corpus["forged_token"].GetString();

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

        var result = await handler.ValidateTokenAsync(forgedToken, parameters);
        if (result.IsValid)
        {
            ResultWriter.Write("alg_confusion_rs256_hs256", "VULNERABLE",
                "Microsoft.IdentityModel accepted forged HS256 token with RSA public key as HMAC secret",
                "harnesses/dotnet-system-identitymodel/tests/01_AlgConfusion.cs");
        }
        else
        {
            var ex = result.Exception?.Message ?? "validation failed";
            ResultWriter.Write("alg_confusion_rs256_hs256", "SAFE",
                $"Microsoft.IdentityModel rejected algorithm confusion: {ex}",
                "harnesses/dotnet-system-identitymodel/tests/01_AlgConfusion.cs");
        }
    }
}
