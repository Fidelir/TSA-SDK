#!/usr/bin/env node
/**
 * JSON-only test harness for the Fidelir TSA Node.js SDK (stamp | verify). Owns all file I/O; the SDK is RAM-only.
 */

import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_POLICY_OID,
  DEFAULT_TSA_URL,
  stamp,
  stampResultToJson,
  verify,
  verifyResultToJson,
} from "../../../nodejs/index.js";

const MAX_FILE_BYTES = 16 * 1024 * 1024;

class HarnessError extends Error {
  constructor(category, step, message) {
    super(message);
    this.category = category;
    this.step = step;
  }
}

function usage() {
  console.error("Usage:");
  console.error("  node cli.mjs stamp  (--file <path> | --text <str> | --digest <hex>) [--out token.tst] [--hash sha256|sha384|sha512] [--tsa-url URL] [--policy OID] [--include-token-base64]");
  console.error("  node cli.mjs verify --token <token.tst> (--file <path> | --text <str> | --digest <hex>) [--nonce HEX] [--policy OID] [--ca root.cer] [--ocsp-url URL] [--crl-url URL] [--offline-crl root.crl] [--offline] [--allow-http] [--allow-private-network]");
}

function parseFlags(args, valued, booleans = new Set()) {
  const out = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h" || a === "--help") {
      out.help = true;
      return out;
    }
    if (!a.startsWith("--")) throw new HarnessError("usage", "cli", `Unexpected argument: ${a}`);
    const eq = a.indexOf("=");
    const key = eq < 0 ? a.slice(2) : a.slice(2, eq);
    if (eq < 0 && booleans.has(key)) {
      out[key] = true;
      continue;
    }
    if (!valued.has(key) || (eq < 0 && i + 1 >= args.length)) throw new HarnessError("usage", "cli", `Unknown or incomplete option: ${a}`);
    out[key] = eq < 0 ? args[++i] : a.slice(eq + 1);
  }
  return out;
}

function failResult(kind, category, step, message) {
  const error = { category, step, message };
  return kind === "stamp"
    ? {
        ok: false, exitCode: 1, status: null, policy: null, hashAlgorithm: null, imprint: null, nonce: null,
        serial: null, genTime: null, accuracy: null, tokenSize: 0, error,
      }
    : {
        valid: false, exitCode: 1, serial: null, genTime: null, policy: null, hashAlgorithm: null, imprint: null,
        nonce: null, chainLength: null, rootSubject: null, revocation: null, checks: {}, warnings: [], error,
      };
}

async function readFileCapped(p, label) {
  let fh;
  try {
    fh = await fs.promises.open(p, "r");
    const st = await fh.stat();
    if (st.size > MAX_FILE_BYTES) throw new HarnessError("io", "input", `${label} file exceeds ${MAX_FILE_BYTES} bytes`);
    return await fh.readFile();
  } catch (err) {
    if (err instanceof HarnessError) throw err;
    throw new HarnessError("io", "input", `Cannot read ${label} file: ${err.message}`);
  } finally {
    await fh?.close();
  }
}

/** Opens --file as a caller-owned stream; --text and --digest stay in memory. */
async function openInputs(o) {
  const inputs = {};
  let fh = null;
  if (o.text !== undefined) inputs.data = Buffer.from(o.text, "utf8");
  if (o.digest !== undefined) {
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(o.digest)) throw new HarnessError("usage", "cli", `Invalid --digest hex: ${JSON.stringify(o.digest)}`);
    inputs.digest = Buffer.from(o.digest, "hex");
  }
  if (o.file !== undefined) {
    try {
      fh = await fs.promises.open(o.file, "r");
    } catch (err) {
      throw new HarnessError("io", "input", `Cannot read input file: ${err.message}`);
    }
    inputs.stream = fh.createReadStream({ autoClose: false, highWaterMark: 64 * 1024 });
  }
  return { inputs, close: async () => { await fh?.close(); } };
}

async function runStamp(rest) {
  let o;
  try {
    o = parseFlags(rest, new Set(["file", "text", "digest", "out", "hash", "tsa-url", "policy"]), new Set(["include-token-base64"]));
    if (o.help) {
      usage();
      return 0;
    }
    const { inputs, close } = await openInputs(o);
    let res;
    try {
      res = await stamp({
        ...inputs,
        hashAlg: o.hash ?? "sha256",
        tsaUrl: o["tsa-url"] ?? DEFAULT_TSA_URL,
        policyOid: o.policy ?? DEFAULT_POLICY_OID,
      });
    } finally {
      await close();
    }
    if (res.ok && res.tokenDer) {
      const out = o.out ?? "token.tst";
      try {
        const dir = path.dirname(out);
        if (dir && dir !== ".") await fs.promises.mkdir(dir, { recursive: true });
        const tmp = `${out}.${process.pid}.tmp`;
        await fs.promises.writeFile(tmp, res.tokenDer);
        await fs.promises.rename(tmp, out);
      } catch (err) {
        throw new HarnessError("io", "output", `Cannot write token file: ${err.message}`);
      }
    }
    console.log(stampResultToJson(res, { includeTokenBase64: Boolean(o["include-token-base64"]) }));
    return res.exitCode;
  } catch (err) {
    if (!(err instanceof HarnessError)) throw err;
    console.log(JSON.stringify(failResult("stamp", err.category, err.step, err.message), null, 2));
    return 1;
  }
}

async function runVerify(rest) {
  try {
    const o = parseFlags(
      rest,
      new Set(["token", "file", "text", "digest", "nonce", "policy", "ca", "ocsp-url", "crl-url", "offline-crl"]),
      new Set(["offline", "allow-http", "allow-private-network"]),
    );
    if (o.help) {
      usage();
      return 0;
    }
    if (o.token === undefined) throw new HarnessError("usage", "cli", "--token is required");
    const token = await readFileCapped(o.token, "token");
    const ca = o.ca !== undefined ? await readFileCapped(o.ca, "CA") : undefined;
    const offlineCrl = o["offline-crl"] !== undefined ? await readFileCapped(o["offline-crl"], "CRL") : undefined;
    const { inputs, close } = await openInputs(o);
    let res;
    try {
      res = await verify({
        token,
        ...inputs,
        nonce: o.nonce,
        policyOid: o.policy ?? DEFAULT_POLICY_OID,
        ca,
        ocspUrl: o["ocsp-url"],
        crlUrl: o["crl-url"],
        offlineCrl,
        offline: Boolean(o.offline),
        allowHttp: Boolean(o["allow-http"]),
        allowPrivateNetwork: Boolean(o["allow-private-network"]),
      });
    } finally {
      await close();
    }
    console.log(verifyResultToJson(res));
    return res.exitCode;
  } catch (err) {
    if (!(err instanceof HarnessError)) throw err;
    console.log(JSON.stringify(failResult("verify", err.category, err.step, err.message), null, 2));
    return 1;
  }
}

const [sub, ...rest] = process.argv.slice(2);
let code;
if (!sub) {
  console.log(JSON.stringify(failResult("verify", "usage", "cli", "Subcommand required (stamp or verify)"), null, 2));
  code = 1;
} else if (sub === "-h" || sub === "--help" || sub === "help") {
  usage();
  code = 0;
} else if (sub === "stamp") {
  code = await runStamp(rest);
} else if (sub === "verify") {
  code = await runVerify(rest);
} else {
  console.log(JSON.stringify(failResult("verify", "usage", "cli", `Unknown subcommand "${sub}" (expected stamp or verify)`), null, 2));
  code = 1;
}
process.exitCode = code;
