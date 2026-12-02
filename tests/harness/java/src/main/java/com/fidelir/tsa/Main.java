package com.fidelir.tsa;

import java.io.ByteArrayOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;

/**
 * JSON-only test harness over the in-memory Java SDK. Performs all file I/O.
 *
 * <p>Always prints exactly one JSON document to stdout.
 * Exit codes: 0 success, 1 usage/I/O/network error, 2 cryptographic/policy/chain/revocation failure.
 */
public final class Main {

    private static final int MAX_FILE_BYTES = 16 * 1024 * 1024;
    private static final PrintStream OUT = new PrintStream(System.out, true, StandardCharsets.UTF_8);

    private Main() {}

    private static final class HarnessFail extends Exception {
        final String category;
        final String step;

        HarnessFail(String category, String step, String message) {
            super(message);
            this.category = category;
            this.step = step;
        }
    }

    public static void main(String[] args) {
        if (args.length == 0) {
            System.exit(printVerifyFail(new HarnessFail("usage", "cli", "Subcommand required (stamp or verify)")));
        }
        String[] rest = Arrays.copyOfRange(args, 1, args.length);
        int rc = switch (args[0]) {
            case "-h", "--help", "help" -> printUsage();
            case "stamp" -> runStamp(rest);
            case "verify" -> runVerify(rest);
            default -> printVerifyFail(new HarnessFail("usage", "cli", "Unknown subcommand \"" + args[0] + "\" (expected stamp or verify)"));
        };
        System.exit(rc);
    }

    private static int printUsage() {
        System.err.println("Usage: java -jar fidelir-tsa-harness.jar <stamp|verify> [options]");
        System.err.println("  stamp  (--file <path> | --text <str> | --digest <hex>) [--out token.tst] [--hash sha256|sha384|sha512] [--tsa-url URL] [--policy OID] [--include-token-base64]");
        System.err.println("  verify --token <token.tst> (--file <path> | --text <str> | --digest <hex>) [--nonce HEX] [--policy OID] [--ca root.cer] [--ocsp-url URL] [--crl-url URL] [--offline-crl root.crl] [--offline] [--allow-http] [--allow-private-network]");
        return 0;
    }

    private static int printVerifyFail(HarnessFail f) {
        OUT.println(Models.VerifyResult.fail(1, f.category, f.step, f.getMessage()).toJson());
        return 1;
    }

    private record Parsed(Map<String, String> values, Set<String> flags) {}

    private static Parsed parse(String[] args, Set<String> valued, Set<String> booleans) throws HarnessFail {
        Map<String, String> values = new HashMap<>();
        Set<String> flags = new HashSet<>();
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--")) throw new HarnessFail("usage", "cli", "unrecognized arguments: " + a);
            String key = a.substring(2);
            String inline = null;
            int eq = key.indexOf('=');
            if (eq >= 0) {
                inline = key.substring(eq + 1);
                key = key.substring(0, eq);
            }
            if (inline == null && booleans.contains(key)) {
                flags.add(key);
            } else if (valued.contains(key)) {
                if (inline == null && i + 1 >= args.length) throw new HarnessFail("usage", "cli", "argument --" + key + ": expected one argument");
                values.put(key, inline != null ? inline : args[++i]);
            } else {
                throw new HarnessFail("usage", "cli", "unrecognized arguments: " + a);
            }
        }
        return new Parsed(values, flags);
    }

    private static byte[] readFile(String path, String label) throws HarnessFail {
        try (InputStream in = Files.newInputStream(Path.of(path))) {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] chunk = new byte[64 * 1024];
            int n;
            while ((n = in.read(chunk)) != -1) {
                if (buf.size() + n > MAX_FILE_BYTES) throw new HarnessFail("io", "input", label + " file exceeds " + MAX_FILE_BYTES + " bytes");
                buf.write(chunk, 0, n);
            }
            return buf.toByteArray();
        } catch (IOException | RuntimeException e) {
            throw new HarnessFail("io", "input", "Cannot read " + label + " file: " + e);
        }
    }

    private record Inputs(byte[] data, byte[] digest, InputStream stream) implements AutoCloseable {
        @Override
        public void close() throws IOException {
            if (stream != null) stream.close();
        }
    }

    private static Inputs openInputs(Map<String, String> v) throws HarnessFail {
        byte[] data = v.containsKey("text") ? v.get("text").getBytes(StandardCharsets.UTF_8) : null;
        byte[] digest = null;
        if (v.containsKey("digest")) {
            String d = v.get("digest");
            try {
                digest = HexFormat.of().parseHex(d);
            } catch (IllegalArgumentException e) {
                digest = null;
            }
            if (digest == null || digest.length == 0) throw new HarnessFail("usage", "cli", "Invalid --digest hex: '" + d + "'");
        }
        InputStream stream = null;
        if (v.containsKey("file")) {
            try {
                stream = Files.newInputStream(Path.of(v.get("file")));
            } catch (IOException | RuntimeException e) {
                throw new HarnessFail("io", "input", "Cannot read input file: " + e);
            }
        }
        return new Inputs(data, digest, stream);
    }

    private static void writeAtomic(String path, byte[] data) throws IOException {
        Path target = Path.of(path).toAbsolutePath();
        Files.createDirectories(target.getParent());
        Path tmp = target.resolveSibling(target.getFileName() + "." + ProcessHandle.current().pid() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp.toFile())) {
            out.write(data);
            out.getFD().sync();
        }
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    private static int runStamp(String[] args) {
        boolean includeB64 = Arrays.asList(args).contains("--include-token-base64");
        Models.StampResult res;
        try {
            Parsed p = parse(args, Set.of("file", "text", "digest", "out", "hash", "tsa-url", "policy"), Set.of("include-token-base64"));
            Map<String, String> v = p.values();
            Models.StampOptions so = new Models.StampOptions();
            try (Inputs in = openInputs(v)) {
                so.data = in.data();
                so.stream = in.stream();
                so.digest = in.digest();
                so.hashAlg = v.getOrDefault("hash", "sha256");
                so.tsaUrl = v.getOrDefault("tsa-url", Config.DEFAULT_TSA_URL);
                so.policyOid = v.getOrDefault("policy", Config.DEFAULT_POLICY_OID);
                res = FidelirTsa.stamp(so);
            } catch (IOException e) {
                throw new HarnessFail("io", "input", "Cannot close input file: " + e.getMessage());
            }
            if (res.ok && res.tokenDer != null) {
                try {
                    writeAtomic(v.getOrDefault("out", "token.tst"), res.tokenDer);
                } catch (IOException | RuntimeException e) {
                    throw new HarnessFail("io", "output", "Cannot write token file: " + e);
                }
            }
        } catch (HarnessFail f) {
            res = Models.StampResult.fail(1, f.category, f.step, f.getMessage());
        }
        OUT.println(res.toJson(includeB64));
        return res.exitCode;
    }

    private static int runVerify(String[] args) {
        Models.VerifyResult res;
        try {
            Parsed p = parse(args,
                    Set.of("token", "file", "text", "digest", "nonce", "policy", "ca", "ocsp-url", "crl-url", "offline-crl"),
                    Set.of("offline", "allow-http", "allow-private-network"));
            Map<String, String> v = p.values();
            if (!v.containsKey("token")) throw new HarnessFail("usage", "cli", "the following arguments are required: --token");
            Models.VerifyOptions vo = new Models.VerifyOptions();
            vo.token = readFile(v.get("token"), "token");
            String ca = v.get("ca");
            if (ca != null && !ca.isEmpty()) vo.ca = readFile(ca, "CA");
            String crl = v.get("offline-crl");
            if (crl != null && !crl.isEmpty()) vo.offlineCrl = readFile(crl, "CRL");
            vo.nonce = v.get("nonce");
            vo.policyOid = v.getOrDefault("policy", Config.DEFAULT_POLICY_OID);
            vo.ocspUrl = v.get("ocsp-url");
            vo.crlUrl = v.get("crl-url");
            vo.offline = p.flags().contains("offline");
            vo.allowHttp = p.flags().contains("allow-http");
            vo.allowPrivateNetwork = p.flags().contains("allow-private-network");
            try (Inputs in = openInputs(v)) {
                vo.data = in.data();
                vo.stream = in.stream();
                vo.digest = in.digest();
                res = FidelirTsa.verify(vo);
            } catch (IOException e) {
                throw new HarnessFail("io", "input", "Cannot close input file: " + e.getMessage());
            }
        } catch (HarnessFail f) {
            res = Models.VerifyResult.fail(1, f.category, f.step, f.getMessage());
        }
        OUT.println(res.toJson());
        return res.exitCode;
    }
}
