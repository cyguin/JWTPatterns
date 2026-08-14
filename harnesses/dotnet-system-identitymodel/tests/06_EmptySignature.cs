using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class EmptySignatureTest
{
    [Fact]
    public async Task TestEmptySignature()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "empty_signature.json")));

        var token = corpus["empty_sig_token"].GetString();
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
            ResultWriter.Write("empty_signature", "VULNERABLE",
                "Microsoft.IdentityModel accepted token with empty signature",
                "harnesses/dotnet-system-identitymodel/tests/06_EmptySignature.cs");
        }
        else
        {
            var ex = result.Exception?.Message ?? "validation failed";
            ResultWriter.Write("empty_signature", "SAFE",
                $"Microsoft.IdentityModel rejected empty signature: {ex}",
                "harnesses/dotnet-system-identitymodel/tests/06_EmptySignature.cs");
        }
    }
}
