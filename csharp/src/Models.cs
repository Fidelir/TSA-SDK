using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fidelir.Tsa;

public sealed class ErrorInfo
{
    [JsonPropertyName("category")]
    public string Category { get; init; } = "";

    [JsonPropertyName("step")]
    public string Step { get; init; } = "";

    [JsonPropertyName("message")]
    public string Message { get; init; } = "";
}

public sealed class CheckResult
{
    [JsonPropertyName("passed")]
    public bool Passed { get; init; }

    [JsonPropertyName("detail")]
    public string Detail { get; init; } = "";
}

public sealed class RevocationInfo
{
    [JsonPropertyName("method")]
    public string Method { get; init; } = "";

    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("source")]
    public string Source { get; init; } = "";

    [JsonPropertyName("thisUpdate")]
    public string? ThisUpdate { get; init; }

    [JsonPropertyName("nextUpdate")]
    public string? NextUpdate { get; init; }

    [JsonPropertyName("fallbackUsed")]
    public bool FallbackUsed { get; init; }
}

public sealed class StampResult
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    [JsonPropertyName("ok")]
    public bool Ok { get; set; }

    [JsonPropertyName("exitCode")]
    public int ExitCode { get; set; }

    [JsonPropertyName("status")]
    public string? Status { get; set; }

    [JsonPropertyName("policy")]
    public string? Policy { get; set; }

    [JsonPropertyName("hashAlgorithm")]
    public string? HashAlgorithm { get; set; }

    [JsonPropertyName("imprint")]
    public string? Imprint { get; set; }

    [JsonPropertyName("nonce")]
    public string? Nonce { get; set; }

    [JsonPropertyName("serial")]
    public string? Serial { get; set; }

    [JsonPropertyName("genTime")]
    public string? GenTime { get; set; }

    [JsonPropertyName("accuracy")]
    public string? Accuracy { get; set; }

    [JsonPropertyName("tokenSize")]
    public int TokenSize { get; set; }

    [JsonIgnore]
    public byte[]? TokenDer { get; set; }

    [JsonPropertyName("error")]
    public ErrorInfo? Error { get; set; }

    [JsonPropertyName("tokenBase64")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TokenBase64 { get; private set; }

    public static StampResult Fail(int exitCode, string category, string step, string message) => new()
    {
        Ok = false,
        ExitCode = exitCode,
        Error = new ErrorInfo { Category = category, Step = step, Message = message },
    };

    public string ToJson(bool includeTokenBase64 = false)
    {
        TokenBase64 = includeTokenBase64 && TokenDer is not null ? Convert.ToBase64String(TokenDer) : null;
        try
        {
            return JsonSerializer.Serialize(this, JsonOpts);
        }
        finally
        {
            TokenBase64 = null;
        }
    }
}

public sealed class VerifyResult
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    [JsonPropertyName("valid")]
    public bool Valid { get; set; }

    [JsonPropertyName("exitCode")]
    public int ExitCode { get; set; }

    [JsonPropertyName("serial")]
    public string? Serial { get; set; }

    [JsonPropertyName("genTime")]
    public string? GenTime { get; set; }

    [JsonPropertyName("policy")]
    public string? Policy { get; set; }

    [JsonPropertyName("hashAlgorithm")]
    public string? HashAlgorithm { get; set; }

    [JsonPropertyName("imprint")]
    public string? Imprint { get; set; }

    [JsonPropertyName("nonce")]
    public string? Nonce { get; set; }

    [JsonPropertyName("chainLength")]
    public int? ChainLength { get; set; }

    [JsonPropertyName("rootSubject")]
    public string? RootSubject { get; set; }

    [JsonPropertyName("revocation")]
    public RevocationInfo? Revocation { get; set; }

    [JsonPropertyName("checks")]
    public Dictionary<string, CheckResult> Checks { get; } = new();

    [JsonPropertyName("warnings")]
    public List<string> Warnings { get; } = new();

    [JsonPropertyName("error")]
    public ErrorInfo? Error { get; set; }

    public static VerifyResult Fail(int exitCode, string category, string step, string message) => new()
    {
        Valid = false,
        ExitCode = exitCode,
        Error = new ErrorInfo { Category = category, Step = step, Message = message },
    };

    public string ToJson() => JsonSerializer.Serialize(this, JsonOpts);
}
