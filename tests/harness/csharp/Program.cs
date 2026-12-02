using Fidelir.Tsa;

namespace Fidelir.Tsa.Harness;

/// <summary>JSON-only test harness over the in-memory Fidelir.Tsa SDK. Performs all file I/O.</summary>
internal static class Program
{
    private const int MaxFileBytes = 16 * 1024 * 1024;

    private sealed class HarnessFail : Exception
    {
        public ErrorInfo Info { get; }

        public HarnessFail(string category, string step, string message) : base(message) =>
            Info = new ErrorInfo { Category = category, Step = step, Message = message };
    }

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0) return PrintVerifyFail("usage", "cli", "Subcommand required (stamp or verify)");
        return args[0] switch
        {
            "-h" or "--help" or "help" => PrintUsage(),
            "stamp" => await RunStampAsync(args[1..]),
            "verify" => await RunVerifyAsync(args[1..]),
            _ => PrintVerifyFail("usage", "cli", $"Unknown subcommand \"{args[0]}\" (expected stamp or verify)"),
        };
    }

    private static int PrintUsage()
    {
        Console.Error.WriteLine("Usage: FidelirTsaHarness <stamp|verify> [options]");
        Console.Error.WriteLine("  stamp  (--file <path> | --text <str> | --digest <hex>) [--out token.tst] [--hash sha256|sha384|sha512] [--tsa-url URL] [--policy OID] [--include-token-base64]");
        Console.Error.WriteLine("  verify --token <token.tst> (--file <path> | --text <str> | --digest <hex>) [--nonce HEX] [--policy OID] [--ca root.cer] [--ocsp-url URL] [--crl-url URL] [--offline-crl root.crl] [--offline] [--allow-http] [--allow-private-network]");
        return 0;
    }

    private static int PrintVerifyFail(string category, string step, string message)
    {
        Console.WriteLine(VerifyResult.Fail(1, category, step, message).ToJson());
        return 1;
    }

    private static (Dictionary<string, string> Values, HashSet<string> Flags) Parse(string[] args, string[] valued, string[] booleans)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var flags = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (!a.StartsWith("--", StringComparison.Ordinal)) throw new HarnessFail("usage", "cli", $"unrecognized arguments: {a}");
            string key = a[2..];
            string? inline = null;
            int eq = key.IndexOf('=');
            if (eq >= 0)
            {
                inline = key[(eq + 1)..];
                key = key[..eq];
            }
            if (inline is null && booleans.Contains(key))
            {
                flags.Add(key);
            }
            else if (valued.Contains(key))
            {
                if (inline is null && i + 1 >= args.Length) throw new HarnessFail("usage", "cli", $"argument --{key}: expected one argument");
                values[key] = inline ?? args[++i];
            }
            else
            {
                throw new HarnessFail("usage", "cli", $"unrecognized arguments: {a}");
            }
        }
        return (values, flags);
    }

    private static byte[] ReadFile(string path, string label)
    {
        try
        {
            using var f = File.OpenRead(path);
            using var ms = new MemoryStream();
            var buf = new byte[64 * 1024];
            int n;
            while ((n = f.Read(buf, 0, buf.Length)) > 0)
            {
                if (ms.Length + n > MaxFileBytes) throw new HarnessFail("io", "input", $"{label} file exceeds {MaxFileBytes} bytes");
                ms.Write(buf, 0, n);
            }
            return ms.ToArray();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new HarnessFail("io", "input", $"Cannot read {label} file: {e.Message}");
        }
    }

    private sealed class Inputs : IDisposable
    {
        public byte[]? Data { get; init; }
        public byte[]? Digest { get; init; }
        public Stream? Stream { get; init; }
        public void Dispose() => Stream?.Dispose();
    }

    private static Inputs OpenInputs(Dictionary<string, string> v)
    {
        byte[]? data = v.TryGetValue("text", out var t) ? System.Text.Encoding.UTF8.GetBytes(t) : null;
        byte[]? digest = null;
        if (v.TryGetValue("digest", out var d))
        {
            try
            {
                digest = Convert.FromHexString(d);
            }
            catch (FormatException)
            {
                digest = null;
            }
            if (digest is not { Length: > 0 }) throw new HarnessFail("usage", "cli", $"Invalid --digest hex: '{d}'");
        }
        Stream? stream = null;
        if (v.TryGetValue("file", out var p))
        {
            try
            {
                stream = File.OpenRead(p);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                throw new HarnessFail("io", "input", $"Cannot read input file: {e.Message}");
            }
        }
        return new Inputs { Data = data, Digest = digest, Stream = stream };
    }

    private static void WriteAtomic(string path, byte[] data)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        string tmp = $"{path}.{Environment.ProcessId}.tmp";
        File.WriteAllBytes(tmp, data);
        File.Move(tmp, path, overwrite: true);
    }

    private static async Task<int> RunStampAsync(string[] args)
    {
        bool includeB64 = args.Contains("--include-token-base64");
        StampResult result;
        try
        {
            var (v, _) = Parse(args, new[] { "file", "text", "digest", "out", "hash", "tsa-url", "policy" }, new[] { "include-token-base64" });
            using (var inp = OpenInputs(v))
            {
                result = await FidelirTsa.StampAsync(new StampOptions
                {
                    Data = inp.Data,
                    Stream = inp.Stream,
                    Digest = inp.Digest,
                    HashAlg = v.GetValueOrDefault("hash"),
                    TsaUrl = v.GetValueOrDefault("tsa-url"),
                    PolicyOid = v.GetValueOrDefault("policy"),
                });
            }
            if (result.Ok && result.TokenDer is not null)
            {
                try
                {
                    WriteAtomic(v.GetValueOrDefault("out", "token.tst"), result.TokenDer);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
                {
                    throw new HarnessFail("io", "output", $"Cannot write token file: {e.Message}");
                }
            }
        }
        catch (HarnessFail f)
        {
            result = StampResult.Fail(1, f.Info.Category, f.Info.Step, f.Info.Message);
        }
        Console.WriteLine(result.ToJson(includeB64));
        return result.ExitCode;
    }

    private static async Task<int> RunVerifyAsync(string[] args)
    {
        VerifyResult result;
        try
        {
            var (v, flags) = Parse(
                args,
                new[] { "token", "file", "text", "digest", "nonce", "policy", "ca", "ocsp-url", "crl-url", "offline-crl" },
                new[] { "offline", "allow-http", "allow-private-network" });
            if (!v.TryGetValue("token", out var tokenPath)) throw new HarnessFail("usage", "cli", "the following arguments are required: --token");
            byte[] token = ReadFile(tokenPath, "token");
            byte[]? ca = v.TryGetValue("ca", out var caPath) && caPath.Length > 0 ? ReadFile(caPath, "CA") : null;
            byte[]? crl = v.TryGetValue("offline-crl", out var crlPath) && crlPath.Length > 0 ? ReadFile(crlPath, "CRL") : null;
            using var inp = OpenInputs(v);
            result = await FidelirTsa.VerifyAsync(new VerifyOptions
            {
                Token = token,
                Data = inp.Data,
                Stream = inp.Stream,
                Digest = inp.Digest,
                Nonce = v.GetValueOrDefault("nonce"),
                PolicyOid = v.GetValueOrDefault("policy"),
                Ca = ca,
                OcspUrl = v.GetValueOrDefault("ocsp-url"),
                CrlUrl = v.GetValueOrDefault("crl-url"),
                OfflineCrl = crl,
                Offline = flags.Contains("offline"),
                AllowHttp = flags.Contains("allow-http"),
                AllowPrivateNetwork = flags.Contains("allow-private-network"),
            });
        }
        catch (HarnessFail f)
        {
            result = VerifyResult.Fail(1, f.Info.Category, f.Info.Step, f.Info.Message);
        }
        Console.WriteLine(result.ToJson());
        return result.ExitCode;
    }
}
