// HTTP transport and network policy (docs/sdk-contract.md §4, §5)

import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { USER_AGENT, TransportError } from "./config.js";

/**
 * @typedef {Object} HttpRequest
 * @property {"GET"|"POST"} method
 * @property {string} url
 * @property {Buffer|null} body
 * @property {string|null} contentType
 * @property {number} maxBytes
 * @property {number} timeout  seconds
 * @property {string[]|null} [pinnedAddresses]  policy-validated addresses; the built-in transport dials
 *   one of them (TLS SNI and Host stay the URL host), closing the DNS-rebinding window
 */

function describeFetchError(err, timeout) {
  if (err?.name === "TimeoutError") return `timed out after ${timeout} s`;
  const base = err?.message || String(err);
  const cause = err?.cause;
  if (!cause) return base;
  const causeMsg = [cause.code, cause.message].filter(Boolean).join(": ");
  return causeMsg ? `${base} (${causeMsg})` : base;
}

async function discardBody(res) {
  try {
    await res.body?.cancel();
  } catch {
    // ignore
  }
}

async function readBoundedBody(res, maxBytes, context, timeout) {
  const declared = res.headers.get("content-length");
  if (declared !== null && /^\d+$/.test(declared.trim()) && Number(declared) > maxBytes) {
    await discardBody(res);
    throw new TransportError(`${context} response exceeded ${maxBytes} byte limit`);
  }
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new TransportError(`${context} response exceeded ${maxBytes} byte limit`);
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
  } catch (err) {
    if (err instanceof TransportError) throw err;
    throw new TransportError(`${context} failed while reading response: ${describeFetchError(err, timeout)}`);
  }
  return Buffer.concat(chunks, total);
}

/** One pinned request to a validated address; resolves with the body of a 200 response. */
function pinnedRequest(req, url, ip) {
  const context = `${req.method} ${req.url}`;
  const isHttps = url.protocol === "https:";
  const headers = { "User-Agent": USER_AGENT, Host: url.host };
  if (req.contentType) headers["Content-Type"] = req.contentType;
  return new Promise((resolve, reject) => {
    const r = (isHttps ? https : http).request(
      {
        method: req.method,
        hostname: ip,
        port: url.port || (isHttps ? 443 : 80),
        path: `${url.pathname || "/"}${url.search}`,
        headers,
        servername: isHttps ? url.hostname : undefined,
        timeout: Math.ceil(req.timeout * 1000),
      },
      (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          reject(new TransportError(`${context} returned HTTP ${res.statusCode}`));
          return;
        }
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total > req.maxBytes) {
            r.destroy();
            reject(new TransportError(`${context} response exceeded ${req.maxBytes} byte limit`));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => resolve(Buffer.concat(chunks, total)));
        res.on("error", (err) => reject(err));
      },
    );
    r.on("timeout", () => r.destroy(new Error(`timed out after ${req.timeout} s`)));
    r.on("error", reject);
    if (req.body) r.write(req.body);
    r.end();
  });
}

/** Built-in transport over the policy-validated addresses (see HttpRequest.pinnedAddresses). */
async function pinnedTransport(req) {
  const url = new URL(req.url);
  let lastErr;
  for (const ip of req.pinnedAddresses) {
    try {
      return await pinnedRequest(req, url, ip);
    } catch (err) {
      if (err instanceof TransportError) throw err;
      lastErr = err;
    }
  }
  throw new TransportError(`${req.method} ${req.url} failed: ${lastErr?.message ?? lastErr}`);
}

/** Built-in transport: no redirects, no proxies, bounded body. */
export async function defaultTransport(req) {
  if (req.pinnedAddresses?.length) return pinnedTransport(req);
  const context = `${req.method} ${req.url}`;
  const headers = { "User-Agent": USER_AGENT };
  if (req.contentType) headers["Content-Type"] = req.contentType;
  let res;
  try {
    res = await fetch(req.url, {
      method: req.method,
      headers,
      body: req.body ?? undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(Math.ceil(req.timeout * 1000)),
    });
  } catch (err) {
    throw new TransportError(`${context} failed: ${describeFetchError(err, req.timeout)}`);
  }
  if (res.status !== 200) {
    await discardBody(res);
    const loc = res.status >= 300 && res.status < 400 ? " (redirects are not followed)" : "";
    throw new TransportError(`${context} returned HTTP ${res.status}${loc}`);
  }
  return readBoundedBody(res, req.maxBytes, context, req.timeout);
}

/** Run one request through the configured transport and normalize every failure to TransportError. */
export async function fetchBytes(transport, method, url, maxBytes, timeout, body = null, contentType = null, pinnedAddresses = null) {
  const t = transport || defaultTransport;
  let data;
  try {
    data = await t({ method, url, body, contentType, maxBytes, timeout, pinnedAddresses });
  } catch (err) {
    if (err instanceof TransportError) throw err;
    throw new TransportError(`${method} ${url} failed: ${err?.message ?? err}`);
  }
  if (!(Buffer.isBuffer(data) || data instanceof Uint8Array)) {
    throw new TransportError(`${method} ${url} failed: transport returned ${typeof data}`);
  }
  if (data.length > maxBytes) throw new TransportError(`${method} ${url} response exceeded ${maxBytes} byte limit`);
  return Buffer.isBuffer(data) ? data : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

function splitUrl(url) {
  try {
    const u = new URL(url);
    let host = u.hostname;
    if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
    return { scheme: u.protocol.replace(/:$/, "").toLowerCase(), host };
  } catch {
    return null;
  }
}

export function isHttpUrl(url) {
  if (typeof url !== "string") return false;
  const p = splitUrl(url);
  return p !== null && (p.scheme === "http" || p.scheme === "https") && p.host !== "";
}

const BLOCKED_V4 = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
const BLOCKED_V6 = [["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8]];

function v4ToBig(ip) {
  return ip.split(".").reduce((acc, o) => (acc << 8n) | BigInt(Number(o)), 0n);
}

function v6ToBig(ip) {
  let s = ip.split("%")[0];
  const m = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (m) {
    const v = v4ToBig(m[2]);
    s = `${m[1]}${(v >> 16n).toString(16)}:${(v & 0xffffn).toString(16)}`;
  }
  const [head, tail] = s.includes("::") ? s.split("::") : [s, null];
  const hs = head ? head.split(":") : [];
  const ts = tail ? tail.split(":") : [];
  const groups = tail === null ? hs : [...hs, ...Array(8 - hs.length - ts.length).fill("0"), ...ts];
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g || "0", 16)), 0n);
}

function inNet(value, base, prefix, bits) {
  const shift = BigInt(bits - prefix);
  return (value >> shift) === (base >> shift);
}

function blockedIp(ip) {
  if (net.isIPv4(ip)) {
    const v = v4ToBig(ip);
    return BLOCKED_V4.some(([b, p]) => inNet(v, v4ToBig(b), p, 32));
  }
  const v = v6ToBig(ip);
  if (v >> 32n === 0xffffn) {
    const v4 = v & 0xffffffffn;
    return BLOCKED_V4.some(([b, p]) => inNet(v4, v4ToBig(b), p, 32));
  }
  return BLOCKED_V6.some(([b, p]) => inNet(v, v6ToBig(b), p, 128));
}

/** RFC 5952 text form; IPv4-mapped addresses as ::ffff:a.b.c.d. */
function formatIp(ip) {
  if (net.isIPv4(ip)) return ip;
  const v = v6ToBig(ip);
  if (v >> 32n === 0xffffn) {
    const x = v & 0xffffffffn;
    return `::ffff:${[24n, 16n, 8n, 0n].map((s) => (x >> s) & 0xffn).join(".")}`;
  }
  const g = Array.from({ length: 8 }, (_, i) => Number((v >> BigInt(112 - 16 * i)) & 0xffffn));
  let bestStart = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestStart < 0) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

/**
 * [reason, validated addresses] for a certificate-embedded URL. The addresses are the DNS answers
 * that passed the policy; callers pin them for the fetch (HttpRequest.pinnedAddresses). With
 * allowPrivateNetwork the policy is waived and no addresses are pinned. DNS failure throws.
 */
export async function urlPolicyCheck(url, allowHttp, allowPrivateNetwork) {
  const p = splitUrl(url);
  if (p === null || (p.scheme !== "http" && p.scheme !== "https") || !p.host) return ["unsupported URL scheme", null];
  if (p.scheme === "http" && !allowHttp) return ["plain HTTP not allowed", null];
  if (allowPrivateNetwork) return [null, null];
  let addrs;
  if (net.isIP(p.host)) {
    addrs = [p.host];
  } else {
    try {
      addrs = (await dns.promises.lookup(p.host, { all: true, verbatim: true })).map((a) => a.address);
    } catch (err) {
      throw new TransportError(`cannot resolve host ${p.host}: ${err?.code ?? err?.message ?? err}`);
    }
  }
  for (const ip of addrs) {
    if (blockedIp(ip)) return [`non-public address ${formatIp(ip)}`, null];
  }
  return [null, addrs];
}

/** Reason a certificate-embedded URL is blocked, or null. DNS failure throws TransportError. */
export async function urlPolicyViolation(url, allowHttp, allowPrivateNetwork) {
  return (await urlPolicyCheck(url, allowHttp, allowPrivateNetwork))[0];
}
