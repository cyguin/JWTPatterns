using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;

public class JkuInjectionTest
{
    [Fact]
    public async Task TestJkuInjection()
    {
        var root = ResultWriter.GetRepoRoot();
        var corpus = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            File.ReadAllText(Path.Combine(root, "fixtures", "corpus", "jku_injection.json")));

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

        try
        {
            var result = await handler.ValidateTokenAsync(token, parameters);
            if (result.IsValid)
            {
                ResultWriter.Write("jku_injection", "SAFE",
                    "Microsoft.IdentityModel ignored jku header and verified against provided key",
                    "harnesses/dotnet-system-identitymodel/tests/05_JkuInjection.cs");
            }
            else
            {
                var ex = result.Exception?.Message ?? "validation failed";
                ResultWriter.Write("jku_injection", "ERROR",
                    $"Microsoft.IdentityModel threw unexpected error for jku token: {ex}",
                    "harnesses/dotnet-system-identitymodel/tests/05_JkuInjection.cs");
            }
        }
        catch (Exception ex)
        {
            var msg = ex.Message;
            if (msg.Contains("connection refused") || msg.Contains("localhost:9999"))
                ResultWriter.Write("jku_injection", "VULNERABLE",
                    $"Microsoft.IdentityModel attempted to fetch jku URL: {msg}",
                    "harnesses/dotnet-system-identitymodel/tests/05_JkuInjection.cs");
            else
                ResultWriter.Write("jku_injection", "ERROR",
                    $"Microsoft.IdentityModel threw unexpected error for jku token: {msg}",
                    "harnesses/dotnet-system-identitymodel/tests/05_JkuInjection.cs");
        }
    }
}
