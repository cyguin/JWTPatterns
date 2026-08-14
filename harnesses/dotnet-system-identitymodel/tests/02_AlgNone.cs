using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class AlgNoneTest
{
    [Fact]
    public async Task TestAlgNone()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "alg_none.json")));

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
            ResultWriter.Write("alg_none", "VULNERABLE",
                "Microsoft.IdentityModel accepted alg:none token",
                "harnesses/dotnet-system-identitymodel/tests/02_AlgNone.cs");
        }
        else
        {
            var ex = result.Exception?.Message ?? "validation failed";
            ResultWriter.Write("alg_none", "SAFE",
                $"Microsoft.IdentityModel rejected alg:none: {ex}",
                "harnesses/dotnet-system-identitymodel/tests/02_AlgNone.cs");
        }
    }
}
