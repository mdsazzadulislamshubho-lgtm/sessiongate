// SessionGate — cookie-session portal (no browser extension).
//
// How it works:
//   1. Admin adds a website ("app") and establishes ONE master session for it,
//      either by logging in once inside the streamed cloud browser, or by
//      importing cookies (Cookie-Editor JSON / Playwright storageState / raw
//      Cookie header).
//   2. The master session (cookies + localStorage) is stored AES-256-GCM
//      encrypted on the server. It is NEVER sent to any user's browser.
//   3. A user logs in to this portal and clicks the app. The server clones
//      the master session into a fresh, isolated Chromium context for that
//      user and streams the page as video frames. Everyone is logged in to
//      the same account, but each person has their own page/mouse/keyboard,
//      so users never fight over one screen.
//   4. No extension, no password or cookie ever reaches the user.
//
// Only use this for accounts you own or are licensed to share. Sharing a
// third-party account can violate that service's terms; the browser
// isolation does not isolate data inside the shared account itself.

const http = require("http");
const https = require("https");
const net = require("net");
const tls = require("tls");
const zlib = require("zlib");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const os = require("os");
const { WebSocketServer } = require("ws");
const { chromium } = require("playwright");

const PORT = Number(process.env.PORT || 3100);
const HOST = process.env.HOST || "0.0.0.0";
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE_URLS === "true";
const ENABLE_DEMO = process.env.ENABLE_DEMO !== "false";
const MAX_SESSIONS = Number(process.env.MAX_SESSIONS || 10);
const IDLE_MS = Number(process.env.IDLE_MS || 15 * 60 * 1000);
const HARD_MS = Number(process.env.HARD_MS || 2 * 60 * 60 * 1000);
const ROOT = __dirname;
const DATA_DIR = process.env.DATA_DIR || (fs.existsSync("/data") ? "/data" : path.join(ROOT, "data"));
const DB_FILE = path.join(DATA_DIR, "db.json");
fs.mkdirSync(DATA_DIR, { recursive: true });

// ---------- master key (encrypts stored cookie sessions at rest) ----------
function loadMasterKey() {
  if (process.env.MASTER_KEY) {
    const k = Buffer.from(process.env.MASTER_KEY, "base64");
    if (k.length !== 32) throw new Error("MASTER_KEY must be base64 of 32 bytes");
    return k;
  }
  const keyFile = path.join(DATA_DIR, "master.key");
  if (fs.existsSync(keyFile)) return Buffer.from(fs.readFileSync(keyFile, "utf8").trim(), "hex");
  const k = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, k.toString("hex"), { mode: 0o600 });
  return k;
}
const MASTER_KEY = loadMasterKey();
function encryptJSON(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", MASTER_KEY, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString("base64")).join(".");
}
function decryptJSON(s) {
  const [iv, tag, data] = s.split(".").map((x) => Buffer.from(x, "base64"));
  const decipher = crypto.createDecipheriv("aes-256-gcm", MASTER_KEY, iv);
  decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8"));
}

// ---------- tiny JSON database ----------
let db = { admin: null, users: [], apps: [], logs: [] };
if (fs.existsSync(DB_FILE)) {
  try { db = { ...db, ...JSON.parse(fs.readFileSync(DB_FILE, "utf8")) }; } catch (e) { console.error("db read failed", e.message); }
}
function saveDb() {
  const tmp = DB_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}
function logEvent(type, detail) {
  db.logs.unshift({ at: new Date().toISOString(), type, detail });
  db.logs = db.logs.slice(0, 500);
  saveDb();
}
const uid = () => crypto.randomBytes(9).toString("base64url");

// ---------- outbound proxy (exit IP) ----------
// OUTBOUND_PROXY env ba admin UI theke set kora proxy diye sob upstream
// traffic jabe: proxy-mode fetch, proxied WebSocket, ar Playwright browser
// (stream/worker/keepalive). Format:
//   http://user:pass@host:port | https://... | socks5://user:pass@host:port
// Admin UI diye set korle db-te AES encrypted save hoy (password plaintext
// db/UI/log kothao jay na); UI-te sudhu masked rup dekha jay.
function parseOutboundProxy(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  let u;
  try { u = new URL(s); } catch { throw new Error("Proxy URL thik nai — jemon: http://user:pass@host:port"); }
  const protocol = u.protocol.replace(":", "").toLowerCase();
  if (!["http", "https", "socks5", "socks5h"].includes(protocol)) {
    throw new Error("Proxy protocol sudhu http / https / socks5 hobe");
  }
  if (!u.hostname) throw new Error("Proxy host nai");
  const port = Number(u.port) || (protocol === "https" ? 443 : protocol.startsWith("socks") ? 1080 : 80);
  return {
    protocol, host: u.hostname, port,
    username: u.username ? decodeURIComponent(u.username) : "",
    password: u.password ? decodeURIComponent(u.password) : "",
  };
}
function maskOutboundProxy(p) {
  if (!p) return null;
  const auth = p.username ? `${encodeURIComponent(p.username)}${p.password ? ":***" : ""}@` : "";
  return `${p.protocol}://${auth}${p.host}:${p.port}`;
}
function outboundProxyConfig() {
  // db (admin UI) age, tarpor OUTBOUND_PROXY env.
  if (db.outboundProxyEnc) {
    try {
      const raw = decryptJSON(db.outboundProxyEnc).url;
      const p = parseOutboundProxy(raw);
      if (p) return { ...p, source: "admin" };
    } catch { /* noshto hole env-te pore jao */ }
  }
  if (process.env.OUTBOUND_PROXY) {
    try {
      const p = parseOutboundProxy(process.env.OUTBOUND_PROXY);
      if (p) return { ...p, source: "env" };
    } catch (e) { console.error("OUTBOUND_PROXY env vul:", e.message); }
  }
  return null;
}
function publicOutboundProxy() {
  const p = outboundProxyConfig();
  if (!p) return { configured: false, source: null, masked: null };
  return { configured: true, source: p.source, masked: maskOutboundProxy(p),
    protocol: p.protocol, host: p.host, port: p.port, hasPassword: !!p.password };
}
function invalidateProxyContexts() {
  // Proxy bodle gele purono context/jar purono exit IP dhore rakhe:
  // live stream, persistent worker, proxy jar sob fele dao jate porer
  // request/session notun IP diyei jay (majhkhane IP bodle gele Google
  // session flag kore). liveSessions/workerPool/proxyJars pore declare
  // holeo ei function sudhu runtime-e (API call-e) chole.
  try { proxyJars.clear(); } catch {}
  try { for (const id of [...liveSessions.keys()]) closeBrowserSession(id).catch(() => {}); } catch {}
  try {
    for (const [k, w] of [...workerPool.entries()]) {
      workerPool.delete(k);
      try { w.context.close().catch(() => {}); } catch {}
    }
  } catch {}
}
function setOutboundProxy(raw) {
  const s = String(raw || "").trim();
  if (!s) {
    db.outboundProxyEnc = null;
    saveDb();
    invalidateProxyContexts();
    logEvent("outbound-proxy", "Outbound proxy clear kora hoyeche (env thakle setai cholbe)");
    return publicOutboundProxy();
  }
  const p = parseOutboundProxy(s); // validate age, vul hole throw
  db.outboundProxyEnc = encryptJSON({ url: s });
  saveDb();
  invalidateProxyContexts();
  logEvent("outbound-proxy", `Outbound proxy set: ${maskOutboundProxy(p)}`);
  return publicOutboundProxy();
}
function playwrightProxy() {
  const p = outboundProxyConfig();
  if (!p) return undefined;
  const scheme = p.protocol === "socks5h" ? "socks5" : p.protocol;
  return {
    server: `${scheme}://${p.host}:${p.port}`,
    ...(p.username ? { username: p.username } : {}),
    ...(p.password ? { password: p.password } : {}),
    bypass: "localhost,127.0.0.1",
  };
}
const isLocalHost = (h) => ["localhost", "127.0.0.1", "::1"].includes(String(h).toLowerCase());

// Proxy diye target host:port porjonto ekta plain TCP tunnel banao.
function connectViaOutboundProxy(p, targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const fail = (msg) => reject(new Error(`Outbound proxy (${maskOutboundProxy(p)}) diye connect hoyni: ${msg}`));
    const timer = setTimeout(() => { try { sock.destroy(); } catch {} fail("timeout"); }, 30000);
    const done = (sock) => { clearTimeout(timer); resolve(sock); };
    let sock;
    const onErr = (e) => { clearTimeout(timer); fail(e.message); };
    if (p.protocol === "socks5" || p.protocol === "socks5h") {
      sock = net.connect(p.port, p.host);
      sock.once("error", onErr);
      sock.once("connect", () => {
        const methods = p.username ? [0x00, 0x02] : [0x00];
        sock.write(Buffer.from([0x05, methods.length, ...methods]));
        let stage = 0;
        let buf = Buffer.alloc(0);
        const onData = (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          try {
            if (stage === 0) {
              if (buf.length < 2) return;
              if (buf[0] !== 0x05 || buf[1] === 0xff) throw new Error("SOCKS5 auth method reject");
              const method = buf[1]; buf = buf.subarray(2);
              if (method === 0x02) {
                const un = Buffer.from(p.username), pw = Buffer.from(p.password);
                sock.write(Buffer.concat([Buffer.from([0x01, un.length]), un, Buffer.from([pw.length]), pw]));
                stage = 1;
              } else { stage = 2; sendConnect(); }
            }
            if (stage === 1) {
              if (buf.length < 2) return;
              if (buf[1] !== 0x00) throw new Error("SOCKS5 username/password vul");
              buf = buf.subarray(2); stage = 2; sendConnect();
            }
            if (stage === 3) {
              if (buf.length < 5) return;
              if (buf[1] !== 0x00) throw new Error(`SOCKS5 connect fail (code ${buf[1]})`);
              const atyp = buf[3];
              const need = atyp === 0x01 ? 10 : atyp === 0x04 ? 22 : 5 + buf[4] + 2;
              if (buf.length < need) return;
              sock.off("data", onData);
              const rest = buf.subarray(need);
              if (rest.length) sock.unshift(rest);
              sock.off("error", onErr);
              done(sock);
            }
          } catch (e) { clearTimeout(timer); try { sock.destroy(); } catch {} fail(e.message); }
        };
        const sendConnect = () => {
          stage = 3;
          const hostBuf = Buffer.from(targetHost);
          const portBuf = Buffer.alloc(2); portBuf.writeUInt16BE(targetPort);
          if (net.isIPv4(targetHost)) {
            sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01]), Buffer.from(targetHost.split(".").map(Number)), portBuf]));
          } else {
            sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));
          }
        };
        sock.on("data", onData);
      });
      return;
    }
    // http/https proxy: CONNECT tunnel (https proxy hole age proxy-r sathe TLS)
    const startConnect = (s) => {
      const auth = p.username
        ? `Proxy-Authorization: Basic ${Buffer.from(`${p.username}:${p.password}`).toString("base64")}\r\n` : "";
      s.write(`CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${auth}Proxy-Connection: keep-alive\r\n\r\n`);
      let buf = Buffer.alloc(0);
      const onData = (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf("\r\n\r\n");
        if (idx < 0) { if (buf.length > 65536) { s.off("data", onData); fail("CONNECT response boro"); } return; }
        s.off("data", onData);
        const statusLine = buf.subarray(0, buf.indexOf("\r\n")).toString();
        const code = Number((statusLine.match(/HTTP\/\d\.\d\s+(\d+)/) || [])[1]);
        if (code !== 200) { try { s.destroy(); } catch {} clearTimeout(timer); fail(`CONNECT ${code || statusLine}`); return; }
        const rest = buf.subarray(idx + 4);
        if (rest.length) s.unshift(rest);
        s.off("error", onErr);
        done(s);
      };
      s.on("data", onData);
    };
    if (p.protocol === "https") {
      sock = tls.connect({ host: p.host, port: p.port, servername: p.host });
      sock.once("error", onErr);
      sock.once("secureConnect", () => startConnect(sock));
    } else {
      sock = net.connect(p.port, p.host);
      sock.once("error", onErr);
      sock.once("connect", () => startConnect(sock));
    }
  });
}

// fetch()-er moto, kintu outbound proxy thakle tunnel diye jay.
// Proxy na thakle / localhost hole normal fetch.
async function outboundFetch(url, opts = {}) {
  const p = outboundProxyConfig();
  const u = new URL(url);
  // opts.bypassProxy sudhu admin flow-diagnostic compare mode-e use hoy
  // (proxy IP vs direct IP alada kore bojhar jonno); normal proxy path-e na.
  if (!p || opts.bypassProxy || isLocalHost(u.hostname)) return fetch(url, opts);
  const targetPort = Number(u.port) || (u.protocol === "https:" ? 443 : 80);
  let sock = await connectViaOutboundProxy(p, u.hostname, targetPort);
  if (u.protocol === "https:") {
    sock = await new Promise((resolve, reject) => {
      const ts = tls.connect({ socket: sock, servername: u.hostname }, () => resolve(ts));
      ts.once("error", reject);
    });
  }
  const method = (opts.method || "GET").toUpperCase();
  const body = opts.body ? (Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(String(opts.body))) : null;
  const lines = [`${method} ${u.pathname}${u.search} HTTP/1.1`, `Host: ${u.host}`];
  for (const [k, v] of Object.entries(opts.headers || {})) {
    if (["host", "connection", "content-length", "accept-encoding"].includes(k.toLowerCase())) continue;
    lines.push(`${k}: ${v}`);
  }
  lines.push("Accept-Encoding: gzip, deflate, br");
  if (body) lines.push(`Content-Length: ${body.length}`);
  lines.push("Connection: close", "", "");
  const raw = await new Promise((resolve, reject) => {
    const chunks = [];
    const timer = setTimeout(() => { try { sock.destroy(); } catch {} reject(new Error("Outbound proxy upstream timeout")); }, 120000);
    sock.on("data", (c) => chunks.push(c));
    sock.once("end", () => { clearTimeout(timer); resolve(Buffer.concat(chunks)); });
    sock.once("error", (e) => { clearTimeout(timer); reject(e); });
    sock.write(lines.join("\r\n"));
    if (body) sock.write(body);
  });
  const headEnd = raw.indexOf("\r\n\r\n");
  if (headEnd < 0) throw new Error("Outbound proxy upstream response bujha jayni");
  const headLines = raw.subarray(0, headEnd).toString("latin1").split("\r\n");
  const status = Number((headLines[0].match(/HTTP\/\d\.\d\s+(\d+)/) || [])[1]) || 502;
  const headers = new Headers();
  const setCookies = [];
  let chunked = false, encoding = "";
  for (const line of headLines.slice(1)) {
    const i = line.indexOf(":");
    if (i < 0) continue;
    const k = line.slice(0, i).trim().toLowerCase(), v = line.slice(i + 1).trim();
    if (k === "set-cookie") { setCookies.push(v); continue; }
    if (k === "transfer-encoding" && /chunked/i.test(v)) chunked = true;
    if (k === "content-encoding") encoding = v.toLowerCase();
    if (["connection", "transfer-encoding", "content-length", "content-encoding", "keep-alive"].includes(k)) continue;
    try { headers.append(k, v); } catch {}
  }
  for (const sc of setCookies) { try { headers.append("set-cookie", sc); } catch {} }
  let data = raw.subarray(headEnd + 4);
  if (chunked) {
    const parts = [];
    let off = 0;
    while (off < data.length) {
      const eol = data.indexOf("\r\n", off);
      if (eol < 0) break;
      const size = parseInt(data.subarray(off, eol).toString().split(";")[0], 16);
      if (!size) break;
      parts.push(data.subarray(eol + 2, eol + 2 + size));
      off = eol + 2 + size + 2;
    }
    data = Buffer.concat(parts);
  }
  try {
    if (encoding.includes("gzip")) data = zlib.gunzipSync(data);
    else if (encoding.includes("deflate")) data = zlib.inflateSync(data);
    else if (encoding.includes("br")) data = zlib.brotliDecompressSync(data);
  } catch { /* decompress na hole raw-i thak */ }
  const noBody = method === "HEAD" || status === 204 || status === 304 || (status >= 100 && status < 200);
  return new Response(noBody ? null : data, { status, headers });
}

// Proxied WebSocket upstream-er jonno agent (ws library agent option).
function outboundWsAgent(target) {
  const p = outboundProxyConfig();
  if (!p || isLocalHost(target.hostname)) return undefined;
  const isTls = target.protocol === "wss:" || target.protocol === "https:";
  const port = Number(target.port) || (isTls ? 443 : 80);
  const agent = new (isTls ? https.Agent : http.Agent)({ keepAlive: false });
  agent.createConnection = (options, callback) => {
    connectViaOutboundProxy(p, target.hostname, port).then((sock) => {
      if (!isTls) return callback(null, sock);
      const ts = tls.connect({ socket: sock, servername: target.hostname }, () => callback(null, ts));
      ts.once("error", (e) => callback(e));
    }).catch((e) => callback(e));
  };
  return agent;
}

// Seed admin from env (optional) and the built-in demo app.
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64);
  return salt.toString("hex") + ":" + hash.toString("hex");
}
function verifyPassword(pw, stored) {
  try {
    const [salt, hash] = stored.split(":");
    const calc = crypto.scryptSync(pw, Buffer.from(salt, "hex"), 64);
    return crypto.timingSafeEqual(calc, Buffer.from(hash, "hex"));
  } catch { return false; }
}
if (!db.admin && process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
  db.admin = { username: process.env.ADMIN_USERNAME, hash: hashPassword(process.env.ADMIN_PASSWORD) };
  saveDb();
}
if (ENABLE_DEMO && !db.apps.some((a) => a.demo)) {
  db.apps.push({
    id: uid(), name: "Demo Site (test)", url: `http://localhost:${PORT}/demo`,
    allowedDomains: "", color: "#7c5cff", demo: true,
    sessionEnc: null, cookieCount: 0, connectedAt: null, createdAt: new Date().toISOString(),
  });
  saveDb();
}

// ---------- Reelovio-style Flow proxy server pool ----------
// Server 1/2/3 = alada app, alada encrypted session/cookie. Admin prottek
// server-e alada account Connect ba Cookie import korbe; user login korlei
// selected/least-loaded connected server-er Flow proxy open hoy.
const FLOW_URL = process.env.FLOW_URL || "https://flow.google.com/";
// Flow page nije flow.google.com-e thakleo tar JS API/media call jay
// aisandbox-pa.googleapis.com (Labs API), storage.googleapis.com,
// gstatic/googleusercontent-e. Client-side rw() sob cross-host call proxy
// diye pathay, tai ei host gula allowed na thakle proxy 403 dito, Flow
// app access-check fail kore /unavailable dekhaito (57 cookie thaka
// sotteo). Suffix match hoy: googleapis.com dile sob subdomain cholbe.
const FLOW_DOMAINS = "flow.google.com,labs.google,accounts.google.com,google.com,google.com.bd,ogs.google.com,play.google.com,googleapis.com,gstatic.com,googleusercontent.com,ggpht.com,googlevideo.com,ytimg.com,youtube.com,google-analytics.com,googletagmanager.com,recaptcha.net,firebaseapp.com,firebaseio.com";
function ensureFlowServers() {
  let changed = false;
  // Purono Google Flow app thakle setake Server 1 baniye nao (session thakbe).
  const legacy = db.apps.find((a) => !a.demo && !a.serverSlot && /flow\.google\.com/i.test(a.url || ""));
  if (legacy) { legacy.kind = "flow"; legacy.serverSlot = 1; legacy.name = legacy.name || "Google Flow — Server 1"; changed = true; }
  // Age theke thaka Server 1/2/3-er allowedDomains-e notun Flow API host
  // gula merge koro (session/app id thakbe, sudhu domain list barbe).
  for (const a of db.apps.filter((x) => x.kind === "flow")) {
    const have = new Set((a.allowedDomains || "").split(/[,\s]+/).filter(Boolean).map((d) => d.toLowerCase()));
    for (const d of FLOW_DOMAINS.split(",")) if (!have.has(d)) { have.add(d); changed = true; }
    a.allowedDomains = [...have].join(",");
  }
  for (let slot = 1; slot <= 3; slot++) {
    if (!db.apps.some((a) => a.kind === "flow" && a.serverSlot === slot)) {
      db.apps.push({ id: uid(), name: `Google Flow — Server ${slot}`, url: FLOW_URL,
        allowedDomains: FLOW_DOMAINS, color: ["#7c5cff", "#00c2a8", "#ff8a5c"][slot - 1],
        kind: "flow", serverSlot: slot, sessionEnc: null, cookieCount: 0,
        connectedAt: null, lastKeepaliveAt: null, createdAt: new Date().toISOString() });
      changed = true;
    }
  }
  if (changed) saveDb();
  return db.apps.filter((a) => a.kind === "flow").sort((a, b) => a.serverSlot - b.serverSlot);
}
ensureFlowServers();
function flowServerLoad(app) {
  let n = 0;
  for (const k of proxyJars.keys()) if (k.endsWith("|" + app.id)) n++;
  return n;
}
// Session thaklei Online, kintu "ready" mane cookie jothesto + keepalive
// fresh — 9-cookie Server 2 Online dekhaleo worker/proxy-r jonno durbol,
// tai pick/worker age ready server ney, durbol ta sudhu fallback.
function flowServerReady(app) {
  if (!app.sessionEnc) return false;
  if ((app.cookieCount || 0) >= 20) return true;
  const ka = app.lastKeepaliveAt ? Date.parse(app.lastKeepaliveAt) : 0;
  return (app.cookieCount || 0) >= 12 && ka > Date.now() - 2 * 3600 * 1000;
}
function publicFlowServer(app, auth) {
  const selected = auth ? (db.userServer || {})[auth.username] : null;
  const ka = app.lastKeepaliveAt ? Date.parse(app.lastKeepaliveAt) : 0;
  return { id: app.id, slot: app.serverSlot, name: `Server ${app.serverSlot}`,
    connected: !!app.sessionEnc, ready: flowServerReady(app), cookieCount: app.cookieCount || 0,
    connectedAt: app.connectedAt, lastKeepaliveAt: app.lastKeepaliveAt || null,
    keepaliveAgeSec: ka ? Math.max(0, Math.round((Date.now() - ka) / 1000)) : null,
    lastKeepaliveError: app.lastKeepaliveError || null,
    activeUsers: flowServerLoad(app), model: "Lower Priority",
    status: !app.sessionEnc ? "offline" : flowServerLoad(app) >= 20 ? "busy" : "online",
    selected: selected === app.serverSlot, proxyUrl: `/proxy/${app.id}/`,
    // My browser = user-er nijer browser-e notun tab-e proxy Flow (smooth,
    // stream na). Stream = server browser-er video stream (backup).
    myBrowserUrl: `/proxy/${app.id}/`, streamAppId: app.id };
}
function sortFlowServers(list) {
  return list.sort((a, b) =>
    (flowServerReady(b) - flowServerReady(a)) ||
    (flowServerLoad(a) - flowServerLoad(b)) ||
    ((b.cookieCount || 0) - (a.cookieCount || 0)) ||
    (a.serverSlot - b.serverSlot));
}
function pickFlowServer(auth) {
  const servers = ensureFlowServers();
  const wanted = (db.userServer || {})[auth.username];
  const chosen = servers.find((a) => a.serverSlot === wanted && a.sessionEnc);
  if (chosen && flowServerReady(chosen)) return chosen;
  const online = sortFlowServers(servers.filter((a) => a.sessionEnc));
  // User jeta select koreche seta durbol hole ready server-e pathao,
  // ready na thakle select koratai (Online dekhano server-i khulbe).
  return online.find((a) => flowServerReady(a)) || chosen || online[0] || null;
}
function clearProxyJars(appId) {
  for (const k of [...proxyJars.keys()]) if (k.endsWith("|" + appId)) proxyJars.delete(k);
}

// ---------- portal auth ----------
const portalSessions = new Map(); // tokenHash -> {role, username, userId, exp}
function createPortalSession(who) {
  const token = crypto.randomBytes(32).toString("base64url");
  const hash = crypto.createHash("sha256").update(token).digest("hex");
  portalSessions.set(hash, { ...who, exp: Date.now() + 7 * 24 * 3600 * 1000 });
  return token;
}
function authFromReq(req) {
  const cookie = req.headers.cookie || "";
  const m = cookie.match(/(?:^|;\s*)portal_session=([^;]+)/);
  if (!m) return null;
  const hash = crypto.createHash("sha256").update(decodeURIComponent(m[1])).digest("hex");
  const s = portalSessions.get(hash);
  if (!s || s.exp < Date.now()) { portalSessions.delete(hash); return null; }
  if (s.role === "user") {
    const u = db.users.find((x) => x.id === s.userId);
    if (!u || !u.active || (u.expiresAt && new Date(u.expiresAt) < new Date())) return null;
  }
  return s;
}
const loginAttempts = new Map(); // ip -> {count, resetAt}
function loginRateLimited(ip) {
  const now = Date.now();
  const r = loginAttempts.get(ip);
  if (!r || r.resetAt < now) { loginAttempts.set(ip, { count: 1, resetAt: now + 10 * 60 * 1000 }); return false; }
  r.count += 1;
  return r.count > 20;
}

// ---------- URL / SSRF guard ----------
function isPrivateHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
  }
  if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  return false;
}
function validateAppUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { return { error: "URL ta thik na — full URL dao, jemon https://example.com" }; }
  if (!["http:", "https:"].includes(u.protocol)) return { error: "Shudhu http/https URL cholbe" };
  if (!ALLOW_PRIVATE && isPrivateHost(u.hostname)) return { error: "Private/localhost URL blocked (ALLOW_PRIVATE_URLS=true dile cholbe)" };
  return { url: u.toString(), host: u.hostname };
}
function allowedHosts(app) {
  const hosts = [new URL(app.url).hostname.toLowerCase()];
  for (const d of (app.allowedDomains || "").split(/[,\s]+/).filter(Boolean)) hosts.push(d.toLowerCase().replace(/^\*\./, ""));
  return hosts;
}
function hostAllowed(app, hostname) {
  const h = hostname.toLowerCase();
  if (allowedHosts(app).some((a) => h === a || h.endsWith("." + a))) return true;
  // Flow app-er khetre stored allowedDomains purono holeo Flow-er API/media
  // host gula allow koro (ensureFlowServers merge-er backup).
  try {
    if (app.kind === "flow" || new URL(app.url).hostname === "flow.google.com") {
      return FLOW_DOMAINS.split(",").some((a) => h === a || h.endsWith("." + a));
    }
  } catch {}
  return false;
}

// ---------- cookie import parsing ----------
function normalizeSameSite(v) {
  if (!v) return undefined;
  const s = String(v).toLowerCase();
  if (s === "no_restriction" || s === "none") return "None";
  if (s === "lax") return "Lax";
  if (s === "strict") return "Strict";
  return undefined;
}
function parseCookieImport(text, app) {
  text = (text || "").trim();
  if (!text) throw new Error("Cookie text khali");
  const appUrl = new URL(app.url);
  // Playwright storageState or Cookie-Editor / EditThisCookie JSON
  if (text.startsWith("{") || text.startsWith("[")) {
    const parsed = JSON.parse(text);
    if (parsed && Array.isArray(parsed.cookies)) {
      // storageState format
      return { cookies: parsed.cookies.map(normalizeCookie), origins: parsed.origins || [] };
    }
    const arr = Array.isArray(parsed) ? parsed : [parsed];
    return { cookies: arr.map(normalizeCookie), origins: [] };
  }
  // Raw Cookie header: a=b; c=d
  const cookies = text.split(";").map((p) => p.trim()).filter(Boolean).map((pair) => {
    const i = pair.indexOf("=");
    if (i < 1) throw new Error("Cookie format bujhte parini: " + pair.slice(0, 40));
    return {
      name: pair.slice(0, i).trim(), value: pair.slice(i + 1).trim(),
      domain: appUrl.hostname, path: "/", secure: appUrl.protocol === "https:", httpOnly: false,
    };
  });
  return { cookies, origins: [] };

  function normalizeCookie(c) {
    if (!c.name || c.value === undefined) throw new Error("Ekta cookie-te name/value nai");
    const out = {
      name: String(c.name), value: String(c.value),
      domain: c.domain || appUrl.hostname, path: c.path || "/",
      secure: !!c.secure, httpOnly: !!c.httpOnly,
    };
    // Host-only cookie (Domain attr chara) subdomain-e jabe na. Playwright
    // storageState-e domain cookie ".google.com", host-only "flow.google.com"
    // akare thake; Cookie-Editor alada hostOnly flag dey. Dui tai rakho,
    // na hole host-only cookie bhul host-e giye session noshto korte pare.
    if (typeof c.hostOnly === "boolean") out.hostOnly = c.hostOnly;
    else if (c.domain) out.hostOnly = !String(c.domain).startsWith(".");
    const ss = normalizeSameSite(c.sameSite);
    if (ss) out.sameSite = ss;
    const exp = c.expires ?? c.expirationDate;
    if (exp && Number(exp) > 0) out.expires = Number(exp);
    return out;
  }
}

// ---------- browser sessions ----------
let browser = null;
const liveSessions = new Map(); // id -> session
function findChromium() {
  if (process.env.CHROMIUM_PATH) return process.env.CHROMIUM_PATH;
  // Prefer the FULL Chromium build over headless-shell (much closer to real
  // Chrome for Google sign-in). Check every place Playwright installs to.
  const roots = [process.env.PLAYWRIGHT_BROWSERS_PATH, "/ms-playwright",
    path.join(os.homedir(), ".cache", "ms-playwright")].filter(Boolean);
  for (const cache of roots) {
    try {
      const dirs = fs.readdirSync(cache).filter((d) => d.startsWith("chromium-")).sort().reverse();
      for (const d of dirs) {
        const exe = path.join(cache, d, "chrome-linux", "chrome");
        if (fs.existsSync(exe)) return exe;
      }
    } catch { /* try next root */ }
  }
  return undefined;
}
let browserProxyKey = null;
async function getBrowser() {
  const proxy = playwrightProxy();
  const key = proxy ? JSON.stringify(proxy) : "";
  // Proxy bodle gele browser relaunch (live session thakle context-level
  // proxy diye notun session gula emnitei notun IP pabe).
  if (browser && browser.isConnected() && key !== browserProxyKey && liveSessions.size === 0) {
    try { await browser.close(); } catch {}
    browser = null;
  }
  if (!browser || !browser.isConnected()) {
    browserProxyKey = key;
    browser = await chromium.launch({
      executablePath: findChromium(),
      ...(proxy ? { proxy } : {}),
      ignoreDefaultArgs: ["--enable-automation"],
      args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-blink-features=AutomationControlled",
        "--no-first-run", "--no-default-browser-check", "--lang=en-US", "--window-size=1920,1080",
        "--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--enable-webgl", "--ignore-gpu-blocklist",
        "--autoplay-policy=no-user-gesture-required"],
    });
  }
  return browser;
}
// ---------- real-Chrome profile (stream/worker browser) ----------
// UA + client hints are derived from the ACTUAL Chromium build so version
// numbers never disagree (a mismatched UA is itself a bot signal).
function chromeProfile(br) {
  const full = (br && br.version && br.version()) || "131.0.6778.33";
  const major = String(full).split(".")[0] || "131";
  return {
    full, major,
    ua: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`,
    secChUa: `"Google Chrome";v="${major}", "Chromium";v="${major}", "Not_A Brand";v="24"`,
  };
}
async function makeContext(br, opts = {}) {
  const prof = chromeProfile(br);
  const proxy = playwrightProxy();
  const context = await br.newContext({
    ...(proxy ? { proxy } : {}),
    viewport: { width: 1280, height: 800 },
    screen: { width: 1920, height: 1080 },
    deviceScaleFactor: 1,
    isMobile: false,
    hasTouch: false,
    colorScheme: "light",
    reducedMotion: "no-preference",
    forcedColors: "none",
    locale: "en-US",
    timezoneId: "Asia/Dhaka",
    userAgent: prof.ua,
    extraHTTPHeaders: {
      "sec-ch-ua": prof.secChUa,
      "sec-ch-ua-mobile": "?0",
      "sec-ch-ua-platform": '"Windows"',
      "accept-language": "en-US,en;q=0.9",
    },
    ...opts,
  });
  await context.addInitScript((prof) => {
    const def = (obj, prop, value) => {
      try { Object.defineProperty(obj, prop, { get: () => value, configurable: true }); } catch {}
    };
    // webdriver: remove from prototype chain entirely (not just undefined)
    try { delete Object.getPrototypeOf(navigator).webdriver; } catch {}
    def(navigator, "webdriver", undefined);
    def(navigator, "platform", "Win32");
    def(navigator, "vendor", "Google Inc.");
    def(navigator, "product", "Gecko");
    def(navigator, "language", "en-US");
    def(navigator, "languages", ["en-US", "en"]);
    def(navigator, "hardwareConcurrency", 8);
    def(navigator, "deviceMemory", 8);
    def(navigator, "maxTouchPoints", 0);
    def(navigator, "pdfViewerEnabled", true);
    // userAgentData consistent with UA + sec-ch-ua headers
    const brands = [
      { brand: "Google Chrome", version: prof.major },
      { brand: "Chromium", version: prof.major },
      { brand: "Not_A Brand", version: "24" },
    ];
    const fullBrands = brands.map((b) => ({ brand: b.brand, version: b.brand === "Not_A Brand" ? "24.0.0.0" : prof.full }));
    def(navigator, "userAgentData", {
      brands, mobile: false, platform: "Windows",
      getHighEntropyValues: async (hints) => {
        const out = { brands, mobile: false, platform: "Windows" };
        for (const h of hints || []) {
          if (h === "fullVersionList") out.fullVersionList = fullBrands;
          else if (h === "uaFullVersion") out.uaFullVersion = prof.full;
          else if (h === "platformVersion") out.platformVersion = "15.0.0";
          else if (h === "architecture") out.architecture = "x86";
          else if (h === "bitness") out.bitness = "64";
          else if (h === "model") out.model = "";
          else if (h === "wow64") out.wow64 = false;
        }
        return out;
      },
      toJSON: () => ({ brands, mobile: false, platform: "Windows" }),
    });
    // plugins / mimeTypes: the 5 built-in PDF plugins real Chrome reports
    const pluginNames = ["PDF Viewer", "Chrome PDF Viewer", "Chromium PDF Viewer", "Microsoft Edge PDF Viewer", "WebKit built-in PDF"];
    const plugins = pluginNames.map((name) => {
      const pl = { name, filename: "internal-pdf-viewer", description: "Portable Document Format", length: 2 };
      pl[0] = { type: "application/pdf", suffixes: "pdf", description: "Portable Document Format" };
      pl[1] = { type: "text/pdf", suffixes: "pdf", description: "Portable Document Format" };
      return pl;
    });
    pluginNames.forEach((n, i) => { plugins[n] = plugins[i]; });
    plugins.item = (i) => plugins[i] || null;
    plugins.namedItem = (n) => plugins[n] || null;
    plugins.refresh = () => {};
    def(navigator, "plugins", plugins);
    const mimes = [
      { type: "application/pdf", suffixes: "pdf", description: "Portable Document Format" },
      { type: "text/pdf", suffixes: "pdf", description: "Portable Document Format" },
    ];
    mimes.forEach((m) => { mimes[m.type] = m; });
    mimes.item = (i) => mimes[i] || null;
    mimes.namedItem = (n) => mimes[n] || null;
    def(navigator, "mimeTypes", mimes);
    // window.chrome like a real install
    if (!window.chrome) window.chrome = {};
    window.chrome.runtime = window.chrome.runtime || {};
    window.chrome.loadTimes = window.chrome.loadTimes || function () { return {}; };
    window.chrome.csi = window.chrome.csi || function () { return {}; };
    window.chrome.app = window.chrome.app || { isInstalled: false, InstallState: { DISABLED: "disabled", INSTALLED: "installed", NOT_INSTALLED: "not_installed" }, RunningState: { CANNOT_RUN: "cannot_run", READY_TO_RUN: "ready_to_run", RUNNING: "running" } };
    // permissions: notifications answer must match Notification.permission
    try {
      const origQuery = navigator.permissions.query.bind(navigator.permissions);
      navigator.permissions.query = (params) => {
        if (params && params.name === "notifications") {
          return Promise.resolve({ state: (window.Notification && Notification.permission) || "default", onchange: null });
        }
        return origQuery(params);
      };
    } catch {}
    // screen: 1920x1080 desktop, taskbar eats 40px
    def(window.screen, "width", 1920);
    def(window.screen, "height", 1080);
    def(window.screen, "availWidth", 1920);
    def(window.screen, "availHeight", 1040);
    def(window.screen, "colorDepth", 24);
    def(window.screen, "pixelDepth", 24);
    def(window, "devicePixelRatio", 1);
    // connection like a normal broadband line
    if (navigator.connection) {
      def(navigator.connection, "effectiveType", "4g");
      def(navigator.connection, "rtt", 50);
      def(navigator.connection, "downlink", 10);
      def(navigator.connection, "saveData", false);
    }
    // WebGL: hide SwiftShader behind a common Intel ANGLE identity
    const patchGL = (proto) => {
      if (!proto) return;
      const orig = proto.getParameter;
      proto.getParameter = function (param) {
        if (param === 37445) return "Intel Inc."; // UNMASKED_VENDOR_WEBGL
        if (param === 37446) return "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"; // UNMASKED_RENDERER_WEBGL
        if (param === 7936) return "WebKit"; // VENDOR
        if (param === 7937) return "WebKit WebGL"; // RENDERER
        return orig.call(this, param);
      };
    };
    try { patchGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype); } catch {}
    try { patchGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype); } catch {}
  }, prof);
  return context;
}
async function openBrowserSession(app, who, mode) {
  if (liveSessions.size >= MAX_SESSIONS) throw new Error("Server busy — ekhon max session cholche, ektu pore try koro");
  // one live session per person per app: close the old one
  for (const [id, s] of liveSessions) {
    if (s.appId === app.id && s.username === who.username && s.mode === mode) await closeBrowserSession(id);
  }
  const br = await getBrowser();
  let storageState;
  if (app.sessionEnc) {
    try { storageState = decryptJSON(app.sessionEnc); } catch { throw new Error("Saved session decrypt hoyni — admin ke abar connect korte bolo"); }
  }
  if (mode === "user" && !storageState) throw new Error("Ei app ekhono connect kora hoyni — admin age login kore session save korbe");
  const context = await makeContext(br, { viewport: { width: 1280, height: 800 }, storageState });
  const page = await context.newPage();
  const session = {
    id: uid(), appId: app.id, appName: app.name, username: who.username, role: who.role,
    mode, context, page, clients: new Set(), createdAt: Date.now(), last: Date.now(), cdp: null,
  };
  // Domain lock: main-frame document navigations may only go to allowed hosts.
  await context.route("**/*", async (route) => {
    try {
      const req = route.request();
      if (req.isNavigationRequest() && req.frame() === page.mainFrame()) {
        const u = new URL(req.url());
        if (["http:", "https:"].includes(u.protocol) && !hostAllowed(app, u.hostname)) {
          broadcast(session, { type: "blocked", url: req.url() });
          return route.abort("blockedbyclient");
        }
      }
    } catch { /* fall through */ }
    return route.continue().catch(() => {});
  });
  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame()) broadcast(session, { type: "url", url: page.url(), title: "" });
  });
  page.on("popup", async (popup) => {
    // Keep everything in the one streamed page.
    try {
      await popup.waitForLoadState("domcontentloaded", { timeout: 8000 }).catch(() => {});
      const u = popup.url();
      await popup.close().catch(() => {});
      if (u && u !== "about:blank" && hostAllowed(app, new URL(u).hostname)) await page.goto(u).catch(() => {});
    } catch { /* ignore */ }
  });
  liveSessions.set(session.id, session);
  await page.goto(app.url, { waitUntil: "domcontentloaded", timeout: 45000 }).catch((e) => {
    broadcast(session, { type: "error", message: "Page load hoyni: " + e.message });
  });
  logEvent(mode === "connect" ? "connect-open" : "app-open", `${who.username} -> ${app.name} (${mode})`);
  return session;
}
function broadcast(session, obj) {
  const msg = JSON.stringify(obj);
  for (const ws of session.clients) {
    if (ws.readyState !== 1) continue;
    // Slow customer net: drop stale motion frames instead of queueing them;
    // the sharp still that follows still gets through.
    if (obj.type === "frame" && obj.mime === "image/jpeg" && ws.bufferedAmount > 512 * 1024) continue;
    ws.send(msg);
  }
}
async function closeBrowserSession(id) {
  const s = liveSessions.get(id);
  if (!s) return;
  liveSessions.delete(id);
  try { await s.cdp?.send("Page.stopScreencast").catch(() => {}); } catch { /* ignore */ }
  for (const ws of s.clients) try { ws.close(); } catch { /* ignore */ }
  try { await s.context.close(); } catch { /* ignore */ }
}
setInterval(() => {
  const now = Date.now();
  for (const [id, s] of liveSessions) {
    if (now - s.last > IDLE_MS || now - s.createdAt > HARD_MS) closeBrowserSession(id);
  }
}, 30000);

// ---------- HTTP helpers ----------
function sendJson(res, code, obj, extraHeaders = {}) {
  res.writeHead(code, { "content-type": "application/json; charset=utf-8", ...extraHeaders });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (c) => { body += c; if (body.length > 16_000_000) req.destroy(); });
    req.on("end", () => {
      try { resolve(body ? JSON.parse(body) : {}); } catch { resolve({}); }
    });
  });
}
function publicApp(app) {
  return {
    id: app.id, name: app.name, url: app.url, allowedDomains: app.allowedDomains || "",
    color: app.color || "#7c5cff", demo: !!app.demo,
    connected: !!app.sessionEnc, cookieCount: app.cookieCount || 0, connectedAt: app.connectedAt,
    kind: app.kind || "app", serverSlot: app.serverSlot || null,
    lastKeepaliveAt: app.lastKeepaliveAt || null,
    model: app.kind === "flow" ? "Lower Priority" : undefined,
  };
}

// ---------- proxy mode (no stream, no extension) ----------
// The target site is fetched by THIS server with the master cookies injected,
// and served back under /proxy/<appId>/... so the page runs natively in the
// user's own browser (smooth, no video stream) while cookies never leave the
// server: Set-Cookie is stripped and kept in a per-user server-side jar.
const proxyJars = new Map(); // username|appId -> {cookies: Map, seededAt}
function isFlowApp(app) {
  try { return app.kind === "flow" || new URL(app.url).hostname === "flow.google.com"; }
  catch { return app.kind === "flow"; }
}
function proxyJar(app, username) {
  const key = username + "|" + app.id;
  let jar = proxyJars.get(key);
  // Jar seeded before the master session was saved (empty/stale) must not
  // stick forever: that sent Flow proxy to the public /about landing even
  // after Session Save. Reseed when the session is newer than the jar, or
  // when a connected app's jar has no cookies at all.
  if (jar && app.sessionEnc) {
    const sessionAt = Date.parse(app.connectedAt || "") || 0;
    if (jar.cookies.size === 0 || sessionAt > (jar.seededAt || 0)) {
      proxyJars.delete(key);
      jar = null;
    }
  }
  if (!jar) {
    jar = { cookies: new Map(), seededAt: Date.now() };
    if (app.sessionEnc) {
      try {
        const state = decryptJSON(app.sessionEnc);
        for (const c of state.cookies || []) {
          // Key-te domain normalize (.google.com == google.com), na hole
          // Set-Cookie diye refresh hole purono+notun dui tai jar-e theke
          // stale cookie age pathiye dito.
          jar.cookies.set(`${c.name}|${cookieDomainOf(c)}|${c.path || "/"}`, { ...c });
        }
        jar.origins = state.origins || [];
      } catch { /* start empty */ }
    }
    proxyJars.set(key, jar);
  }
  return jar;
}
function cookieDomainOf(c) { return (c.domain || "").replace(/^\./, "").toLowerCase(); }
function cookieHostOnly(c) {
  if (typeof c.hostOnly === "boolean") return c.hostOnly;
  // storageState: ".google.com" = domain cookie, "flow.google.com" = host-only.
  return !!c.domain && !String(c.domain).startsWith(".");
}
function jarCookieHeader(jar, targetUrl) {
  const now = Date.now() / 1000;
  const host = targetUrl.hostname.toLowerCase();
  const matched = [];
  for (const c of jar.cookies.values()) {
    if (c.expires && c.expires > 0 && c.expires < now) continue;
    const dom = cookieDomainOf(c);
    if (dom) {
      if (cookieHostOnly(c)) { if (host !== dom) continue; }
      else if (host !== dom && !host.endsWith("." + dom)) continue;
    }
    // RFC6265 path-match: /foo cookie /foobar-e jabe na, /foo/bar-e jabe.
    const cp = c.path || "/";
    const rp = targetUrl.pathname || "/";
    if (!(rp === cp || (rp.startsWith(cp) && (cp.endsWith("/") || rp[cp.length] === "/")))) continue;
    if (c.secure && targetUrl.protocol !== "https:") continue;
    matched.push(c);
  }
  // Browser order: lomba path age, tarpor specific domain age. Ek name-er
  // ekadhik cookie (SID .google.com + SID flow.google.com) thakle server
  // sadharonoto prothom ta ney, tai order matter kore.
  matched.sort((a, b) =>
    (b.path || "/").length - (a.path || "/").length ||
    cookieDomainOf(b).length - cookieDomainOf(a).length);
  return matched.map((c) => `${c.name}=${c.value}`).join("; ");
}
// Google web API (aisandbox-pa.googleapis.com ityadi) SAPISID cookie theke
// banano SAPISIDHASH authorization chay. Asol browser-e page JS
// document.cookie theke SAPISID pore hash banay, kintu proxy-te cookie
// server-side thake, JS dekhte pay na — tai hash tao server-e baniye
// header-e bosate hoy, cookie value user-er browser-e jay na.
// origin hote hobe page-er origin (https://flow.google.com), API host na.
function sapisidAuthHeader(jar, origin) {
  // Asol browser (gapi/closure) ek header-e tin scheme-i pathay:
  // "SAPISIDHASH ts_hash SAPISID1PHASH ts_hash SAPISID3PHASH ts_hash".
  // Kichu Google API 3P/1P variant verify kore, tai ja ja cookie ache
  // sob scheme eksathe bosao, sudhu prothom ta na.
  const names = [["SAPISID", "SAPISIDHASH"], ["__Secure-1PAPISID", "SAPISID1PHASH"], ["__Secure-3PAPISID", "SAPISID3PHASH"]];
  const ts = Math.floor(Date.now() / 1000);
  const parts = [];
  for (const [name, scheme] of names) {
    for (const c of jar.cookies.values()) {
      if (c.name !== name || !c.value) continue;
      const dom = cookieDomainOf(c);
      if (dom && dom !== "google.com" && !dom.endsWith(".google.com")) continue;
      if (c.expires && c.expires > 0 && c.expires < Date.now() / 1000) continue;
      const hash = crypto.createHash("sha1").update(`${ts} ${c.value} ${origin}`).digest("hex");
      parts.push(`${scheme} ${ts}_${hash}`);
      break;
    }
  }
  return parts.length ? parts.join(" ") : null;
}
// Client JS document.cookie dekhte pay na, tai nije SAPISIDHASH banale
// seta bhul/empty hash hobe. Server-er banano hash-i bosbe: client-er
// SAPISID* token fele dao, onno scheme (Bearer OAuth) thakle rekhe dao.
function mergeSapisidAuth(existing, serverAuth) {
  const kept = String(existing || "")
    .replace(/\bSAPISID(?:1P|3P)?HASH\s+\S+/gi, " ")
    .replace(/\s+/g, " ").trim();
  return [kept, serverAuth].filter(Boolean).join(" ") || null;
}
function jarStoreSetCookie(jar, setCookie, targetUrl) {
  // One Set-Cookie string (fetch getSetCookie gives an array).
  const parts = setCookie.split(";").map((s) => s.trim());
  const first = parts.shift();
  const i = first.indexOf("=");
  if (i < 1) return;
  const cookie = {
    name: first.slice(0, i).trim(), value: first.slice(i + 1).trim(),
    domain: targetUrl.hostname, path: "/", secure: targetUrl.protocol === "https:",
    httpOnly: false, hostOnly: true,
  };
  for (const attr of parts) {
    const eq = attr.indexOf("=");
    const k = (eq < 0 ? attr : attr.slice(0, eq)).trim();
    const v = eq < 0 ? "" : attr.slice(eq + 1).trim();
    const lk = k.toLowerCase();
    if (lk === "domain" && v) {
      const dom = v.replace(/^\./, "").toLowerCase();
      const host = targetUrl.hostname.toLowerCase();
      // Onno domain-er cookie set kora jabe na (browser-o reject kore).
      if (host !== dom && !host.endsWith("." + dom)) return;
      cookie.domain = dom;
      cookie.hostOnly = false;
    }
    if (lk === "path" && v) cookie.path = v;
    if (lk === "secure") cookie.secure = true;
    if (lk === "httponly") cookie.httpOnly = true;
    if (lk === "samesite" && v) cookie.sameSite = normalizeSameSite(v);
    if (lk === "expires" && v) { const t = new Date(v).getTime(); if (!Number.isNaN(t)) cookie.expires = Math.floor(t / 1000); }
    if (lk === "max-age" && v && !Number.isNaN(Number(v))) cookie.expires = Math.floor(Date.now() / 1000) + Number(v);
  }
  const key = `${cookie.name}|${cookie.domain}|${cookie.path}`;
  if (cookie.expires && cookie.expires < Date.now() / 1000) jar.cookies.delete(key);
  else jar.cookies.set(key, cookie);
}
function proxyPrefix(appId, host, app) {
  const appHost = new URL(app.url).hostname;
  return host && host !== appHost ? `/proxy/${appId}/@${host}` : `/proxy/${appId}`;
}
const REDIRECT_PARAM_KEYS = ["continue", "redirect_uri", "redirect", "next", "returnUrl", "return_url", "returnTo", "return_to", "callback", "callbackUrl", "callback_url"];
function redirectParamIsProxyOrLocal(value) {
  if (!value) return false;
  let v = String(value);
  // Peel up to two layers of percent-encoding (double-encoded continue).
  for (let i = 0; i < 2; i++) {
    if (/\/proxy\//i.test(v) || /(^|[/:@.])(localhost|127\.0\.0\.1)([:/]|$)/i.test(v)) return true;
    try { const d = decodeURIComponent(v); if (d === v) break; v = d; } catch { break; }
  }
  return /\/proxy\//i.test(v) || /(^|[/:@.])(localhost|127\.0\.0\.1)([:/]|$)/i.test(v);
}
// OAuth/login continue params must point at the REAL target URL, never at
// the proxy/localhost origin (Google returns Error 400 for a foreign
// continue domain, e.g. continue=http://localhost:3100/proxy/<id>/).
// Any continue/redirect param mentioning /proxy/ or localhost is forced
// back to the app origin (https://flow.google.com/ for Flow apps).
function sanitizeRedirectParams(u, app) {
  const appUrl = new URL(app.url);
  const safe = appUrl.origin + "/";
  // Case-insensitive keys, any host: continue=https://<railway>/proxy/<id>/
  // must be caught just like localhost (Google 400s on foreign continue).
  for (const key of [...new Set([...u.searchParams.keys()])]) {
    if (!REDIRECT_PARAM_KEYS.some((k) => k.toLowerCase() === key.toLowerCase())) continue;
    if (u.searchParams.getAll(key).some(redirectParamIsProxyOrLocal)) u.searchParams.set(key, safe);
  }
  // Same for params carried in the hash fragment (#continue=.../proxy/...).
  if (u.hash && u.hash.length > 1) {
    try {
      const hp = new URLSearchParams(u.hash.slice(1));
      let changed = false;
      for (const key of [...new Set([...hp.keys()])]) {
        if (!REDIRECT_PARAM_KEYS.some((k) => k.toLowerCase() === key.toLowerCase())) continue;
        if (hp.getAll(key).some(redirectParamIsProxyOrLocal)) { hp.set(key, safe); changed = true; }
      }
      if (changed) u.hash = hp.toString();
    } catch {}
  }
  return u;
}
// Flow's JS often builds the sign-in URL as a literal
// "https://accounts.google.com/ServiceLogin?continue=" + location.href and
// assigns it to location.href, escaping every client-side hook. Pointing
// that literal at the proxy keeps the navigation same-origin, where the
// server sanitizes continue before it reaches Google.
function rewriteGoogleSignInLiterals(text, app) {
  const safe = new URL(app.url).origin + "/";
  // ANY accounts.google.com literal (not just known sign-in paths): Flow
  // builds ServiceLogin dynamically, e.g. "https://accounts.google.com" +
  // "/ServiceLogin?continue=" + location.href, which escaped the old
  // path-lookahead and navigated straight to Google with a /proxy/ continue.
  let out = text.replace(/https?:\\?\/\\?\/accounts\.google\.com/g,
    `/proxy/${app.id}/@accounts.google.com`);
  out = out.replace(/https?:\\u002[fF]\\u002[fF]accounts\.google\.com/g,
    `/proxy/${app.id}/@accounts.google.com`);
  out = out.replace(/\/\/accounts\.google\.com/g,
    `/proxy/${app.id}/@accounts.google.com`);
  // Literal bad continue values baked into HTML/JS/JSON.
  out = out.replace(/([?&](?:continue|redirect_uri|redirect|next|returnUrl|return_url)=)(?:https?%3A%2F%2F(?:localhost|127\.0\.0\.1)[^"'&\s\\]*|https?:\/\/(?:localhost|127\.0\.0\.1)[^"'&\s]*|[^"'&\s]*%2Fproxy%2F[^"'&\s\\]*|[^"'&\s]*\/proxy\/[^"'&\s]*)/gi,
    (all, pre) => pre + encodeURIComponent(safe));
  return out;
}
function rewriteProxyUrl(raw, app, currentHost) {
  // Returns a proxied path for absolute/relative-to-root URLs on allowed hosts.
  try {
    if (!raw || raw.startsWith("data:") || raw.startsWith("blob:") || raw.startsWith("javascript:") || raw.startsWith("#") || raw.startsWith("mailto:") || raw.startsWith("tel:")) return raw;
    const appUrl = new URL(app.url);
    const u = new URL(raw, `${appUrl.protocol}//${currentHost || appUrl.hostname}`);
    if (!["http:", "https:"].includes(u.protocol)) return raw;
    sanitizeRedirectParams(u, app);
    // Connected Flow: public /about landing link/redirect workspace root-e jabe.
    if (isFlowApp(app) && app.sessionEnc && u.hostname === "flow.google.com" && /^\/about\/?$/.test(u.pathname)) {
      return `/proxy/${app.id}/?__sg_ws=1`;
    }
    // Already a proxy path: keep it (params now sanitized), never double-prefix.
    if (u.pathname.startsWith("/proxy/")) return u.pathname + u.search + u.hash;
    if (!hostAllowed(app, u.hostname)) return u.toString(); // external links stay external, but sanitized
    return proxyPrefix(app.id, u.hostname, app) + u.pathname + u.search + u.hash;
  } catch { return raw; }
}
function proxyInjectScript(app, jar, currentHost, isAdmin, username) {
  const prefix = proxyPrefix(app.id, currentHost, app);
  const appHost = new URL(app.url).hostname;
  const seed = (jar.origins || []).filter((o) => {
    try { return new URL(o.origin).hostname === (currentHost || appHost); } catch { return false; }
  }).flatMap((o) => o.localStorage || []);
  var banner="";
  // Save banner shudhu admin + ekhono connected na hole. Connected app-e
  // (ba non-admin user-er jonno) banner dekhabe na.
  if (isAdmin && !app.sessionEnc) {
    banner = `<script>window.addEventListener("load",function(){
var bar=document.createElement("div");
bar.style.cssText="position:fixed;left:50%;transform:translateX(-50%);bottom:18px;z-index:2147483647;background:#141a30;color:#eef1ff;border:1px solid #7c5cff;border-radius:14px;padding:10px 14px;font-family:system-ui;display:flex;gap:10px;align-items:center;box-shadow:0 12px 40px rgba(0,0,0,.5)";
bar.innerHTML="<span>Login hoye gele session save koro:</span>";
var btn=document.createElement("button");btn.textContent="💾 Save Session";
btn.style.cssText="background:#00c2a8;color:#04231d;border:0;border-radius:9px;padding:9px 14px;font-weight:800;cursor:pointer";
btn.onclick=function(){btn.textContent="Saving...";
var ls=[];try{for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);ls.push({name:k,value:localStorage.getItem(k)})}}catch(e){}
fetch(location.origin+"/api/admin/apps/${app.id}/save-proxy",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({origin:location.origin,localStorage:ls})})
.then(function(r){return r.json()}).then(function(d){btn.textContent=d.ok?"✅ Saved! Ekhon Proxy Open cholbe":"⚠️ "+(d.error||"fail")})
.catch(function(e){btn.textContent="⚠️ "+e.message});};
bar.appendChild(btn);document.body.appendChild(bar);});</script>`;
  }
  var hideUI = isAdmin ? "" : `<script>window.__sgMine=${JSON.stringify(((db.userProjectsByApp||{})[username+"|"+app.id])||[])};</script><script>(function(){
function clean(){
 document.querySelectorAll("button,a,div,span,li").forEach(function(el){
  var t=(el.textContent||"").trim();
  if(!t||t.length>80)return;
  if(/credits?|upgrade|subscribe|billing|manage plan|subscription/i.test(t))el.style.display="none";
  if(/^(settings|account settings|manage account)$/i.test(t))el.style.display="none";
  if(/omni|veo|nano banana|fast|quality|imagen/i.test(t)&&!/lower priority/i.test(t)&&el.children.length<3)el.style.display="none";
 });
 document.querySelectorAll('[aria-label]').forEach(function(el){var al=el.getAttribute("aria-label")||"";if(/credit|upgrade|billing|settings/i.test(al))el.style.display="none";});
 var mine=window.__sgMine||[];
 document.querySelectorAll('a[href*="/project/"]').forEach(function(a){var m=a.href.match(/project\\/([A-Za-z0-9_-]+)/);if(m&&mine.indexOf(m[1])<0)a.style.display="none";});
 var cur=location.pathname.match(/project\\/([A-Za-z0-9_-]+)/);
 if(cur&&mine.indexOf(cur[1])<0){mine.push(cur[1]);window.__sgMine=mine;fetch(location.origin+"/api/my-project",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({project:cur[1],appId:"${app.id}"})}).catch(function(){});}
}
new MutationObserver(clean).observe(document.documentElement,{childList:true,subtree:true});
window.addEventListener("load",clean);setInterval(clean,1500);
})();</script>`;
  return banner + hideUI + `<script>(function(){
var PREFIX=${JSON.stringify(prefix)},APPID=${JSON.stringify(app.id)},APPURL=${JSON.stringify(appHost === "flow.google.com" ? "https://flow.google.com/" : app.url)},SGFLOWWS=${JSON.stringify(isFlowApp(app) && !!app.sessionEnc)};
// Connected Flow session thakle public /about landing-e thakbe na:
// workspace root-e pathiye dao (server-side redirect-er backup).
try{if(SGFLOWWS&&/\\/(about|404)\\/?$/.test(location.pathname)&&location.pathname.indexOf("/proxy/")===0&&location.search.indexOf("__sg_ws")<0){
location.replace("/proxy/"+APPID+"/?__sg_ws=1");}}catch(e){}
try{var seed=${JSON.stringify(seed)};
// Prottek load-e seed bosao: age ekbar proxy khulle localStorage-e
// logged-out state theke gele ekbar-er flag seta ar thik korto na.
// Script head-e app JS-er age chole, tai app seed kora state-i pabe.
seed.forEach(function(i){try{localStorage.setItem(i.name,i.value)}catch(e){}});}catch(e){}
var OURL=window.URL;
var RKEYS=["continue","redirect_uri","redirect","next","returnUrl","return_url","returnTo","return_to","callback","callbackUrl","callback_url"];
function badRedir(v){if(!v)return false;v=String(v);
for(var i=0;i<2;i++){if(/\\/proxy\\//i.test(v)||/(^|[/:@.])(localhost|127\.0\.0\.1)([:/]|$)/i.test(v))return true;
try{var d=decodeURIComponent(v);if(d===v)break;v=d;}catch(e){break;}}
return /\\/proxy\\//i.test(v)||/(^|[/:@.])(localhost|127\.0\.0\.1)([:/]|$)/i.test(v);}
function isRKey(k){return RKEYS.some(function(r){return r.toLowerCase()===String(k).toLowerCase();});}
function cleanParams(x){try{var keys=[];x.searchParams.forEach(function(v,k){if(keys.indexOf(k)<0)keys.push(k);});
keys.forEach(function(k){if(isRKey(k)&&x.searchParams.getAll(k).some(badRedir))x.searchParams.set(k,APPURL);});
if(x.hash&&x.hash.length>1){var hp=new URLSearchParams(x.hash.slice(1)),hc=false,hk=[];
hp.forEach(function(v,k){if(hk.indexOf(k)<0)hk.push(k);});
hk.forEach(function(k){if(isRKey(k)&&hp.getAll(k).some(badRedir)){hp.set(k,APPURL);hc=true;}});
if(hc)x.hash=hp.toString();}}catch(e){}return x;}
function hasBadParam(x){try{var bad=false;x.searchParams.forEach(function(v,k){if(isRKey(k)&&badRedir(v))bad=true;});
return bad;}catch(e){return false;}}
function rw(u){try{if(typeof u!=="string")u=String(u);
if(!u||u.startsWith("data:")||u.startsWith("blob:")||u.startsWith("javascript:")||u.startsWith("#")||u.startsWith("mailto:")||u.startsWith("tel:"))return u;
if(u.startsWith("//"))u=location.protocol+u;
var x=new OURL(u,location.href);
if(x.protocol!=="http:"&&x.protocol!=="https:")return u;
cleanParams(x);
if(x.host===location.host&&x.pathname.startsWith("/proxy/"))return x.pathname+x.search+x.hash;
if(x.host!==location.host){return "/proxy/"+APPID+"/@"+x.host+x.pathname+x.search+x.hash;}
// Upstream app-er nijer /api/ /accounts/ /oauth/ /auth/ call proxy diyei
// jabe. Age /api/ skip hoto bole Flow-er API call SessionGate-er nijer
// API-te giye porto, access-check fail kore /unavailable/404 dekhato.
// Shudhu SessionGate-er nijer injected 2ta call bad: save-proxy, my-project.
if(x.pathname==="/api/my-project"||x.pathname==="/api/admin/apps/"+APPID+"/save-proxy")return u;
if(!/^\\/(admin|studio|flow)(\\/|$)/.test(x.pathname)){return PREFIX+x.pathname+x.search+x.hash;}
return u;}catch(e){return u}}
// Dynamic construction escape: Flow JS may do
//   var u=new URL("https://accounts.google.com/ServiceLogin");
//   u.searchParams.set("continue",location.href); location.href=u;
// Navigation API cannot cancel cross-origin navigations, so rewrite at
// construction time: accounts.google.com URLs become same-origin proxy
// URLs and any continue containing /proxy/ (any host) becomes APPURL.
try{var SGURL=function(u,b){var x=b!==undefined?new OURL(u,b):new OURL(u);
try{cleanParams(x);
if(x.hostname==="accounts.google.com")return new OURL("/proxy/"+APPID+"/@accounts.google.com"+x.pathname+x.search+x.hash,location.href);
}catch(e){}return x;};
SGURL.prototype=OURL.prototype;
if(OURL.createObjectURL)SGURL.createObjectURL=OURL.createObjectURL.bind(OURL);
if(OURL.revokeObjectURL)SGURL.revokeObjectURL=OURL.revokeObjectURL.bind(OURL);
if(OURL.parse)SGURL.parse=function(u,b){try{return new SGURL(u,b);}catch(e){return null;}};
window.URL=SGURL;}catch(e){}
try{["set","append"].forEach(function(m){var orig=URLSearchParams.prototype[m];
URLSearchParams.prototype[m]=function(k,v){if(isRKey(k)&&badRedir(v))v=APPURL;return orig.call(this,k,v);};});}catch(e){}
// setAttribute bypasses the href/action property setters wrapped below.
try{var _sa=Element.prototype.setAttribute;Element.prototype.setAttribute=function(n,v){
try{var ln=String(n).toLowerCase();
if(["href","action","src","poster","data","background","cite","formaction","ping","longdesc"].indexOf(ln)>=0){
v=rw(String(v));}
else if(ln==="srcset"){v=String(v).split(",").map(function(part){var t=part.trim().split(/\s+/);if(t[0])t[0]=rw(t[0]);return t.join(" ");}).join(", ");}
}catch(e){}
return _sa.call(this,n,v);};}catch(e){}
// Property assignment bypass: img.src=..., script.src=..., iframe.src=...,
// video.poster=... direct user IP diye jeto. Sob URL property rw diye nao.
try{[["HTMLImageElement","src"],["HTMLScriptElement","src"],["HTMLLinkElement","href"],
["HTMLIFrameElement","src"],["HTMLMediaElement","src"],["HTMLSourceElement","src"],
["HTMLTrackElement","src"],["HTMLEmbedElement","src"],["HTMLObjectElement","data"],
["HTMLVideoElement","poster"],["HTMLInputElement","src"],["HTMLAnchorElement","href"],
["HTMLAreaElement","href"],["HTMLFormElement","action"],["HTMLBaseElement","href"]]
.forEach(function(pair){try{var C=window[pair[0]];if(!C)return;
var d=Object.getOwnPropertyDescriptor(C.prototype,pair[1]);
if(d&&d.set&&d.configurable){Object.defineProperty(C.prototype,pair[1],{configurable:true,enumerable:d.enumerable,
get:d.get,set:function(v){return d.set.call(this,rw(String(v)));}});}}catch(e){}});}catch(e){}
// EventSource / Worker script URL-o proxy diye; ServiceWorker block
// (SW-r vitore fetch page hook diye jay na, direct IP leak hoto).
try{if(window.EventSource){var OES=window.EventSource;
window.EventSource=function(u,o){return new OES(rw(String(u)),o);};
window.EventSource.prototype=OES.prototype;}}catch(e){}
try{if(window.Worker){var OWk=window.Worker;
window.Worker=function(u,o){return new OWk(rw(String(u)),o);};
window.Worker.prototype=OWk.prototype;}}catch(e){}
try{if(navigator.serviceWorker&&navigator.serviceWorker.register){
navigator.serviceWorker.register=function(){return Promise.reject(new Error("ServiceWorker proxy mode-e off"));};
if(navigator.serviceWorker.getRegistrations)navigator.serviceWorker.getRegistrations().then(function(rs){rs.forEach(function(r){try{r.unregister();}catch(e){}});}).catch(function(){});}}catch(e){}
var of=window.fetch;window.fetch=function(i,o){try{if(typeof i==="string"||i instanceof URL)i=rw(String(i));else if(i&&i.url){var nu=rw(i.url);if(nu!==i.url){try{i=new Request(nu,i);}catch(e){i=nu;}}}}catch(e){}return of.call(this,i,o)};
var xo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=rw(u);return xo.apply(this,arguments)};
if(navigator.sendBeacon){var ob=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=function(u,d){return ob(rw(u),d)};}
var OW=window.WebSocket;window.WebSocket=function(u,p){try{var x=new OURL(u,location.href);
if(!(x.host===location.host&&x.pathname.startsWith("/proxy/"))){var proto=location.protocol==="https:"?"wss:":"ws:";
var path=x.host===location.host?PREFIX+x.pathname:"/proxy/"+APPID+"/@"+x.host+x.pathname;
u=proto+"//"+location.host+path+x.search;}}catch(e){}
return p?new OW(u,p):new OW(u)};window.WebSocket.prototype=OW.prototype;
["pushState","replaceState"].forEach(function(k){var orig=history[k];history[k]=function(s,t,u){if(u)u=rw(String(u));return orig.call(this,s,t,u)}});
var _open=window.open;window.open=function(u){try{if(u){var x=new OURL(u,location.href);
if(x.protocol==="http:"||x.protocol==="https:")u=rw(String(u));}}catch(err){}
return _open.apply(window,arguments.length?[u].concat([].slice.call(arguments,1)):arguments)};
document.addEventListener("click",function(e){var t=e.target.closest&&e.target.closest("button,a");if(t&&/create with google flow|sign in with google/i.test(t.textContent||"")){e.preventDefault();e.stopPropagation();e.stopImmediatePropagation();location.href="/proxy/"+APPID+"/@accounts.google.com/ServiceLogin?continue="+encodeURIComponent(APPURL);return;}},true);
function fixForm(f,sub){try{var a=(sub&&sub.formAction)||f.getAttribute("action")||f.action;if(a){var r=rw(a);if(sub&&sub.formAction)sub.formAction=r;else f.action=r;}
f.querySelectorAll("input[name]").forEach(function(inp){if(isRKey(inp.name)&&badRedir(inp.value))inp.value=APPURL;});}catch(err){}}
document.addEventListener("submit",function(e){fixForm(e.target,e.submitter);},true);
var _fs=HTMLFormElement.prototype.submit;HTMLFormElement.prototype.submit=function(){fixForm(this);return _fs.call(this)};
if(HTMLFormElement.prototype.requestSubmit){var _fr=HTMLFormElement.prototype.requestSubmit;HTMLFormElement.prototype.requestSubmit=function(sub){fixForm(this,sub);return _fr.call(this,sub)};}
function fixAnchor(a){try{var h=a.getAttribute("href");if(!h||h.startsWith("#")||h.startsWith("javascript:")||h.startsWith("mailto:")||h.startsWith("tel:"))return;
var x=new OURL(h,location.href);
if(x.protocol==="http:"||x.protocol==="https:"){
var r=rw(h);if(r!==h)a.setAttribute("href",r);}}catch(err){}}
document.addEventListener("click",function(e){var a=e.target.closest&&e.target.closest("a[href]");if(a)fixAnchor(a);},true);
// Proactively clean anchor/form URLs already in the DOM, so a later
// location.href = a.href (or a default click) never carries a
// localhost/proxy continue to Google.
function scanDom(){try{document.querySelectorAll("a[href]").forEach(fixAnchor);
document.querySelectorAll("form[action]").forEach(function(f){fixForm(f);});
document.querySelectorAll("base").forEach(function(b){var want=PREFIX+"/";if(b.getAttribute("href")!==want)b.setAttribute("href",want);});
document.querySelectorAll("img[src],script[src],link[href],iframe[src],video[src],audio[src],source[src],track[src],embed[src],input[src]").forEach(function(el){
var at=el.hasAttribute("src")?"src":"href";var v=el.getAttribute(at);
if(v){var r=rw(v);if(r!==v)el.setAttribute(at,r);}});
document.querySelectorAll("[srcset]").forEach(function(el){var v=el.getAttribute("srcset");
if(v){var r=v.split(",").map(function(part){var t=part.trim().split(/\s+/);if(t[0])t[0]=rw(t[0]);return t.join(" ");}).join(", ");
if(r!==v)el.setAttribute("srcset",r);}});
}catch(e){}}
try{new MutationObserver(scanDom).observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:["href","action"]});}catch(e){}
window.addEventListener("load",scanDom);setInterval(scanDom,2000);
// Intercept JS setting a.href / form.action directly.
try{var ahd=Object.getOwnPropertyDescriptor(HTMLAnchorElement.prototype,"href");
if(ahd&&ahd.set&&ahd.configurable){Object.defineProperty(HTMLAnchorElement.prototype,"href",{configurable:true,enumerable:ahd.enumerable,
get:ahd.get,set:function(v){try{var x=new OURL(v,location.href);
if(x.hostname==="accounts.google.com"||hasBadParam(x))v=rw(String(v));}catch(e){}return ahd.set.call(this,v);}});}}catch(e){}
try{var fad=Object.getOwnPropertyDescriptor(HTMLFormElement.prototype,"action");
if(fad&&fad.set&&fad.configurable){Object.defineProperty(HTMLFormElement.prototype,"action",{configurable:true,enumerable:fad.enumerable,
get:fad.get,set:function(v){return fad.set.call(this,rw(String(v)));}});}}catch(e){}
// Location assignments: Location.href/assign/replace are unforgeable in
// browsers, so use the Navigation API where available to cancel a
// navigation to accounts.google.com (or any bad continue) and re-issue
// it through the proxy with continue=APPURL. Same-origin proxy
// navigations are additionally sanitized server-side before upstream.
try{["assign","replace"].forEach(function(m){var orig=Location.prototype[m];
if(orig){Location.prototype[m]=function(u){try{var x=new OURL(u,location.href);
if(x.protocol==="http:"||x.protocol==="https:")u=rw(String(u));}catch(e){}
return orig.call(this,u);};}});}catch(e){}
try{if(window.navigation&&navigation.addEventListener){var navBusy=false;
navigation.addEventListener("navigate",function(e){try{if(navBusy)return;
var dest=new OURL(e.destination.url);
if((dest.protocol==="http:"||dest.protocol==="https:")&&!(dest.host===location.host&&dest.pathname.startsWith("/proxy/"))){
var target=rw(dest.href);
if(target!==dest.href&&e.cancelable){e.preventDefault();navBusy=true;
setTimeout(function(){navBusy=false;location.href=target;},0);}}}catch(err){}});}}catch(e){}
})();</script>`;
}
async function handleProxy(req, res, url) {
  const m = url.pathname.match(/^\/proxy\/([^/]+)(\/.*)?$/);
  if (!m) return false;
  const auth = authFromReq(req);
  if (!auth) { res.writeHead(302, { location: "/" }); res.end(); return true; }
  const app = db.apps.find((a) => a.id === m[1]);
  if (!app) { res.writeHead(404); res.end("app not found"); return true; }
  if (auth.role !== "admin" && app.kind !== "flow") {
    const u = db.users.find((x) => x.id === auth.userId);
    if (!(u?.appIds || []).includes(app.id)) { res.writeHead(403); res.end("no access"); return true; }
  }
  // Per-user project isolation (server-side): onner claim kora project direct
  // URL diyeo khulbe na. Nijer notun project prothom visit-e claim hoy.
  if (auth.role !== "admin") {
    const pm = (m[2] || "").match(/\/project\/([A-Za-z0-9_-]+)/);
    if (pm) {
      db.projectOwners = db.projectOwners || {};
      const key = app.id + "|" + pm[1];
      if (db.projectOwners[key] && db.projectOwners[key] !== auth.username) {
        res.writeHead(403, { "content-type": "text/html; charset=utf-8" });
        res.end("<h2>Ei project ta tomar na.</h2><p><a href=\"/flow\">Flow-te fire jao</a></p>");
        return true;
      }
      if (!db.projectOwners[key]) {
        db.projectOwners[key] = auth.username;
        db.userProjectsByApp = db.userProjectsByApp || {};
        const lk = auth.username + "|" + app.id;
        const list = db.userProjectsByApp[lk] = db.userProjectsByApp[lk] || [];
        if (!list.includes(pm[1])) list.push(pm[1]);
        saveDb();
      }
    }
  }
  if (!app.sessionEnc && auth.role !== "admin") { res.writeHead(409, { "content-type": "text/html" }); res.end("<h2>Age admin Connect kore session save korbe, tarpor proxy cholbe.</h2>"); return true; }
  let rest = m[2] || "/";
  if (rest === "/" && !app.sessionEnc && !isFlowApp(app)) {
    // Before connection, land on the app's login/start path. Once connected,
    // "/" is the real dashboard and must be served as-is.
    const start = new URL(app.url);
    if (start.pathname !== "/") {
      res.writeHead(302, { location: `/proxy/${app.id}${start.pathname}${start.search}` });
      res.end();
      return true;
    }
  }
  let targetHost = new URL(app.url).hostname;
  const hostMatch = rest.match(/^\/@([^/]+)(\/.*)?$/);
  if (hostMatch) { targetHost = hostMatch[1]; rest = hostMatch[2] || "/"; }
  if (!hostAllowed(app, targetHost)) { res.writeHead(403); res.end("domain not allowed"); return true; }
  const flowConnected = isFlowApp(app) && !!app.sessionEnc;
  // Connected Flow proxy root = flow.google.com/ workspace, kokhonoi /about
  // public landing na. Direct /about eleo workspace root-e pathao
  // (__sg_ws=done holo loop-guard fallback, tokhon upstream-i serve hobe).
  if (flowConnected && targetHost === "flow.google.com" && /^\/(about|404)\/?$/.test(rest)
      && ["GET", "HEAD"].includes(req.method) && url.searchParams.get("__sg_ws") !== "done") {
    res.writeHead(302, { location: `/proxy/${app.id}/?__sg_ws=1` });
    res.end();
    return true;
  }
  const appUrl = new URL(app.url);
  let upstreamSearch = url.search;
  if (flowConnected && rest === "/") {
    targetHost = "flow.google.com";
    const sp = new URLSearchParams(url.search);
    sp.delete("__sg_ws");
    upstreamSearch = sp.toString() ? "?" + sp.toString() : "";
  }
  const targetOrigin = flowConnected && rest === "/"
    ? "https://flow.google.com"
    : `${appUrl.protocol}//${targetHost === appUrl.hostname ? appUrl.host : targetHost}`;
  const target = new URL(rest + upstreamSearch, targetOrigin);
  // Never forward a localhost/proxy continue to Google (Error 400):
  // clean it here even if client-side interception was bypassed.
  sanitizeRedirectParams(target, app);
  let jar = proxyJar(app, auth.username);

  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (["host", "cookie", "connection", "content-length", "accept-encoding", "forwarded", "via", "x-real-ip"].includes(k)) continue;
    if (k.startsWith("x-forwarded-") || k.startsWith("cf-") || k.startsWith("sec-fetch-")) continue;
    // sec-ch-ua* forward koro: user-er UA-i forward hocche, client hints
    // kete dile UA Chrome bolleo hints nai — mismatch bot signal.
    headers[k] = v;
  }
  if (!headers["user-agent"]) {
    headers["user-agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    headers["sec-ch-ua"] = '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"';
    headers["sec-ch-ua-mobile"] = "?0";
    headers["sec-ch-ua-platform"] = '"Windows"';
  }
  if (!headers["accept-language"]) headers["accept-language"] = "en-US,en;q=0.9";
  // Page-er asol origin (API host na): googleapis call-eo Origin hobe
  // https://flow.google.com, SAPISIDHASH-o ei origin diyei verify hoy.
  const pageOrigin = flowConnected ? "https://flow.google.com" : appUrl.origin;
  const fetchMode = req.headers["sec-fetch-mode"] || "cors";
  // XHR/fetch (GET holeo) Origin pathay asol browser-e; age GET-e origin
  // muche deya hoto bole Google API access-check fail korto. Navigation
  // GET-e origin thake na.
  if (!["GET", "HEAD"].includes(req.method) || fetchMode !== "navigate") headers["origin"] = pageOrigin;
  else delete headers["origin"];
  try { const ref = req.headers.referer ? new URL(req.headers.referer) : null;
    const rm = ref && ref.pathname.match(new RegExp("^/proxy/"+app.id+"(?:/@([^/]+))?(/.*)?$"));
    headers["referer"] = rm ? sanitizeRedirectParams(new URL(`${appUrl.protocol}//${rm[1]||appUrl.hostname}${rm[2]||"/"}${ref.search}`), app).toString() : pageOrigin + "/";
  } catch { headers["referer"] = pageOrigin + "/"; }
  const registrable = (h) => h.split(".").slice(-2).join(".");
  headers["sec-fetch-site"] = targetHost === appUrl.hostname ? "same-origin"
    : registrable(targetHost) === registrable(appUrl.hostname) ? "same-site" : "cross-site";
  headers["sec-fetch-mode"] = fetchMode;
  headers["sec-fetch-dest"] = req.headers["sec-fetch-dest"] || "empty";
  if (req.headers["sec-fetch-user"]) headers["sec-fetch-user"] = req.headers["sec-fetch-user"];
  let body;
  if (!["GET", "HEAD"].includes(req.method)) {
    body = await new Promise((resolve) => {
      const chunks = []; let size = 0;
      req.on("data", (c) => { size += c.length; if (size < 25_000_000) chunks.push(c); });
      req.on("end", () => resolve(Buffer.concat(chunks)));
    });
    // Form posts can carry a hidden continue=localhost/proxy field.
    if (body && /application\/x-www-form-urlencoded/i.test(req.headers["content-type"] || "")) {
      try {
        const params = new URLSearchParams(body.toString("utf8"));
        let changed = false;
        for (const key of [...new Set([...params.keys()])]) {
          if (!REDIRECT_PARAM_KEYS.some((k) => k.toLowerCase() === key.toLowerCase())) continue;
          if (params.getAll(key).some(redirectParamIsProxyOrLocal)) { params.set(key, appUrl.origin + "/"); changed = true; }
        }
        if (changed) body = Buffer.from(params.toString());
      } catch {}
    }
  }
  async function fetchUpstream(tgt) {
    const cookieHeader = jarCookieHeader(jar, tgt);
    if (cookieHeader) headers["cookie"] = cookieHeader; else delete headers["cookie"];
    // Google API host-e SAPISIDHASH authorization server-side bosao
    // (page JS cookie dekhte pay na bole nije banate pare na; nije
    // banale bhul hash hobe, tai client-er SAPISID* token override).
    // x-goog-api-key / x-goog-request-params / x-client-data ityadi
    // client header generic loop-ei forward hoy, ekhane chowa hoy na.
    if (isFlowApp(app) &&
        /(^|\.)(googleapis\.com|labs\.google|google\.com)$/.test(tgt.hostname)) {
      const auth = sapisidAuthHeader(jar, pageOrigin);
      if (auth) headers["authorization"] = mergeSapisidAuth(headers["authorization"], auth);
      if (!headers["x-goog-authuser"]) headers["x-goog-authuser"] = "0";
    }
    const up = await outboundFetch(tgt, { method: req.method, headers, body, redirect: "manual" });
    for (const sc of up.headers.getSetCookie ? up.headers.getSetCookie() : []) {
      jarStoreSetCookie(jar, sc, tgt);
    }
    return up;
  }
  let upstream;
  try {
    upstream = await fetchUpstream(target);
  } catch (e) {
    res.writeHead(502, { "content-type": "text/html" });
    console.error("proxy fetch failed", target.toString(), e.cause?.message || e.message);
    res.end(`<h2>Proxy error</h2><p>${e.cause?.message || e.message}</p><p>Stream mode diye try koro.</p>`);
    return true;
  }
  // Session cookie thaka sotteo upstream /about-e redirect korle workspace
  // root-e rewrite koro. Ekbar bounce-er poro /about ele jar fresh reseed
  // kore server-side ekbar retry; tao hole loop na kore /about fallback.
  let overrideLocation = null;
  const isAboutRedirect = (up) => {
    if (!flowConnected || !["GET", "HEAD"].includes(req.method)) return false;
    if (up.status < 300 || up.status >= 400) return false;
    const loc = up.headers.get("location");
    if (!loc) return false;
    try {
      const lu = new URL(loc, target);
      return lu.hostname === "flow.google.com" && /^\/(about|404)\/?$/.test(lu.pathname);
    } catch { return false; }
  };
  if (isAboutRedirect(upstream)) {
    const tries = Number(url.searchParams.get("__sg_ws") || 0) || 0;
    if (target.pathname === "/" && tries >= 1) {
      proxyJars.delete(auth.username + "|" + app.id);
      jar = proxyJar(app, auth.username);
      try { await upstream.body?.cancel(); } catch {}
      try { upstream = await fetchUpstream(target); } catch { /* keep first response */ }
      if (isAboutRedirect(upstream)) overrideLocation = `/proxy/${app.id}/about?__sg_ws=done`;
    } else {
      overrideLocation = `/proxy/${app.id}/?__sg_ws=1`;
    }
  }
  const outHeaders = {};
  upstream.headers.forEach((v, k) => {
    if (["set-cookie", "content-security-policy", "content-security-policy-report-only", "x-frame-options", "content-encoding", "transfer-encoding", "content-length", "connection"].includes(k)) return;
    outHeaders[k] = v;
  });
  if (overrideLocation) outHeaders.location = overrideLocation;
  else if (outHeaders.location) outHeaders.location = rewriteProxyUrl(outHeaders.location, app, targetHost);
  const ctype = upstream.headers.get("content-type") || "";
  const isText = /text\/html|text\/css|javascript|application\/json/.test(ctype);
  if (isText) {
    let text = await upstream.text();
    if (ctype.includes("text/html")) {
      text = text.replace(/<base\b[^>]*>/gi, "");
      text = text.replace(/(href|src|action|poster|data-src|background|cite|formaction|ping|longdesc)=("|')((?:https?:)?\/\/[^"']+|\/[^"']*)\2/g, (all, attr, q, val) => `${attr}=${q}${rewriteProxyUrl(val.startsWith("//") ? "https:" + val : val, app, targetHost)}${q}`);
      text = text.replace(/srcset=("|')([^"']+)\1/g, (all, q, val) => `srcset=${q}${val.split(",").map((part) => { const t = part.trim().split(/\s+/); if (t[0]) t[0] = rewriteProxyUrl(t[0].startsWith("//") ? "https:" + t[0] : t[0], app, targetHost); return t.join(" "); }).join(", ")}${q}`);
      text = text.replace(/(<meta[^>]+content=["'][^"']*?url=)([^"';]+)/gi, (all, pre, val) => pre + rewriteProxyUrl(val.trim(), app, targetHost));
      text = text.replace(/url\(\s*(["']?)((?:https?:)?\/\/[^)"']+|\/[^)"']+)\1\s*\)/g, (all, q, val) => `url(${q}${rewriteProxyUrl(val.startsWith("//") ? "https:" + val : val, app, targetHost)}${q})`);
      text = rewriteGoogleSignInLiterals(text, app);
      const script = proxyInjectScript(app, jar, targetHost, auth.role === 'admin', auth.username);
      // SPA router (Flow = Angular) base href diye route strip kore.
      // Base muche dile router /proxy/<id>/ kei route bhebe /404-e jay;
      // tai base hobe proxy prefix, upstream origin na.
      const baseTag = `<base href="${proxyPrefix(app.id, targetHost, app)}/">`;
      text = /<head[^>]*>/i.test(text) ? text.replace(/<head[^>]*>/i, (m0)=>m0+baseTag+script) : baseTag + script + text;
    } else if (ctype.includes("text/css")) {
      text = text.replace(/url\(\s*(["']?)((?:https?:)?\/\/[^)"']+|\/[^)"']+)\1\s*\)/g, (all, q, val) => `url(${q}${rewriteProxyUrl(val.startsWith("//") ? "https:" + val : val, app, targetHost)}${q})`);
      text = text.replace(/@import\s+(["'])((?:https?:)?\/\/[^"']+|\/[^"']+)\1/g, (all, q, val) => `@import ${q}${rewriteProxyUrl(val.startsWith("//") ? "https:" + val : val, app, targetHost)}${q}`);
    } else if (/javascript|application\/json/.test(ctype)) {
      text = rewriteGoogleSignInLiterals(text, app);
    }
    const buf = Buffer.from(text);
    outHeaders["content-length"] = buf.length;
    res.writeHead(upstream.status, outHeaders);
    res.end(req.method === "HEAD" ? undefined : buf);
  } else {
    const buf = Buffer.from(await upstream.arrayBuffer());
    outHeaders["content-length"] = buf.length;
    res.writeHead(upstream.status, outHeaders);
    res.end(req.method === "HEAD" ? undefined : buf);
  }
  return true;
}

// ---------- admin Flow diagnostic ----------
// Keno proxy Flow /unavailable dekhay seta ber korar jonno: saved session
// diye (isolated jar-e, live proxy jar mutate na kore) outbound proxy
// diye flow.google.com/ root-e GET kore redirect chain/status/marker
// report kore. Cookie VALUE kokhonoi return hoy na — sudhu name, domain,
// count ar key-cookie presence. Proxy password-o na (host/port/source).
function diagJarFromSession(app) {
  const jar = { cookies: new Map(), seededAt: Date.now(), origins: [] };
  if (!app.sessionEnc) return jar;
  try {
    const state = decryptJSON(app.sessionEnc);
    for (const c of state.cookies || []) {
      jar.cookies.set(`${c.name}|${cookieDomainOf(c)}|${c.path || "/"}`, { ...c });
    }
    jar.origins = state.origins || [];
  } catch { /* noshto session hole empty jar; summary-te count 0 dekhabe */ }
  return jar;
}
const DIAG_KEY_COOKIES = ["SID", "HSID", "SSID", "APISID", "SAPISID",
  "__Secure-1PSID", "__Secure-3PSID", "__Secure-1PAPISID", "__Secure-3PAPISID",
  "__Secure-1PSIDTS", "__Secure-3PSIDTS", "NID", "AEC", "SOCS", "CONSENT"];
function diagCookieSummary(jar) {
  const now = Date.now() / 1000;
  const byDomain = {};
  const present = {};
  let expired = 0;
  for (const c of jar.cookies.values()) {
    const dom = cookieDomainOf(c) || "(host-only/no-domain)";
    byDomain[dom] = (byDomain[dom] || 0) + 1;
    if (c.expires && c.expires > 0 && c.expires < now) expired++;
    if (DIAG_KEY_COOKIES.includes(c.name)) {
      (present[c.name] = present[c.name] || []).push(dom);
    }
  }
  const keyCookies = {};
  for (const name of DIAG_KEY_COOKIES) keyCookies[name] = present[name] || false;
  return { total: jar.cookies.size, expired, byDomain, keyCookies,
    sapisidAuthPossible: !!sapisidAuthHeader(jar, "https://flow.google.com") };
}
function sanitizeDiagUrl(raw, base) {
  try {
    const u = new URL(raw, base);
    u.hash = "";
    for (const key of [...u.searchParams.keys()]) {
      if (/token|code|auth|key|secret|session|password|credential|sid/i.test(key)) {
        u.searchParams.set(key, "[redacted]");
      }
    }
    return u.toString();
  } catch { return String(raw || "").slice(0, 300); }
}
async function diagChain(app, jar, { bypassProxy = false, maxHops = 10 } = {}) {
  const hops = [];
  let current = new URL("https://flow.google.com/");
  let final = null;
  for (let i = 0; i < maxHops; i++) {
    // handleProxy-r navigation header-i mimic koro, jate diagnostic
    // result asol proxy request-er sathe mile.
    const headers = {
      "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
      "sec-ch-ua-mobile": "?0",
      "sec-ch-ua-platform": '"Windows"',
      "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
      "accept-language": "en-US,en;q=0.9",
      "referer": "https://flow.google.com/",
      "sec-fetch-site": current.hostname === "flow.google.com" ? "same-origin" : "cross-site",
      "sec-fetch-mode": "navigate",
      "sec-fetch-dest": "document",
      "sec-fetch-user": "?1",
      "upgrade-insecure-requests": "1",
    };
    const cookieHeader = jarCookieHeader(jar, current);
    if (cookieHeader) headers["cookie"] = cookieHeader;
    let authorizationScheme = null;
    if (/(^|\.)(googleapis\.com|labs\.google|google\.com)$/.test(current.hostname)) {
      const auth = sapisidAuthHeader(jar, "https://flow.google.com");
      if (auth) { headers["authorization"] = auth; authorizationScheme = auth.split(" ")[0]; }
    }
    const cookieNamesSent = cookieHeader
      ? cookieHeader.split(";").map((s) => s.trim().split("=")[0]).filter(Boolean) : [];
    const started = Date.now();
    let up;
    try {
      up = await outboundFetch(current.toString(), { method: "GET", headers, redirect: "manual", bypassProxy });
    } catch (e) {
      const hop = { url: sanitizeDiagUrl(current.toString()), error: e.cause?.message || e.message,
        elapsedMs: Date.now() - started, cookieCountSent: cookieNamesSent.length, cookieNamesSent };
      hops.push(hop);
      final = hop;
      break;
    }
    const setCookieNames = (up.headers.getSetCookie ? up.headers.getSetCookie() : [])
      .map((sc) => sc.split("=")[0].trim()).filter(Boolean);
    for (const sc of up.headers.getSetCookie ? up.headers.getSetCookie() : []) {
      jarStoreSetCookie(jar, sc, current);
    }
    const location = up.headers.get("location");
    const ctype = up.headers.get("content-type") || "";
    let bodyBytes = 0, title = null, markers = null;
    if (/text\/html|application\/json|text\/plain/.test(ctype) || up.status >= 300) {
      try {
        const text = await up.text();
        bodyBytes = Buffer.byteLength(text);
        const tm = text.match(/<title[^>]*>([^<]{0,200})<\/title>/i);
        if (tm) title = tm[1].trim();
        markers = {
          unavailable: /don'?t have access to Flow|not available in your country|isn'?t available/i.test(text),
          workspace: /What should we create/i.test(text),
          aboutLanding: /Where the next wave|Create with Google Flow/i.test(text),
          signIn: /accounts\.google\.com\/v3\/signin|Sign in to continue/i.test(text),
          consent: /Before you continue|consent\.google/i.test(text),
          captchaOrUnusual: /unusual traffic|automated queries|verify you are human|complete the captcha/i.test(text),
        };
      } catch { /* body pora na gele status/location-i jothesto */ }
    } else {
      try { await up.body?.cancel(); } catch {}
    }
    const hop = {
      url: sanitizeDiagUrl(current.toString()),
      status: up.status,
      location: location ? sanitizeDiagUrl(location, current) : null,
      contentType: ctype || null,
      server: up.headers.get("server") || null,
      cacheControl: up.headers.get("cache-control") || null,
      bodyBytes, title, markers,
      cookieCountSent: cookieNamesSent.length, cookieNamesSent,
      authorizationScheme, setCookieNames,
      elapsedMs: Date.now() - started,
    };
    hops.push(hop);
    final = hop;
    if (![301, 302, 303, 307, 308].includes(up.status) || !location) break;
    let next;
    try { next = new URL(location, current); } catch { break; }
    if (!["http:", "https:"].includes(next.protocol)) break;
    if (!hostAllowed(app, next.hostname)) { hop.stoppedAtExternalHost = next.hostname; break; }
    current = next;
  }
  return { hops, finalUrl: final?.url || null, finalStatus: final?.status || null,
    finalPath: (() => { try { return new URL(final?.url || "").pathname; } catch { return null; } })(),
    redirectCount: Math.max(0, hops.length - 1) };
}
function diagVerdict(app, chain) {
  const f = chain.hops[chain.hops.length - 1] || {};
  if (!app.sessionEnc) return "session-missing: Server-e saved session nai, age Connect/Cookie import kore Session Save koro";
  if (f.error) return `upstream-error: ${f.error} (proxy/network diye flow.google.com pouchano jayni)`;
  if (f.markers?.unavailable || chain.finalPath === "/unavailable") {
    return "upstream-unavailable: Google ei session + exit IP combination-e Flow access dicche na (account/region/IP reputation) — cookie pathano hocche kina cookieCountSent diye verify koro";
  }
  if (/accounts\.google\.com/.test(chain.finalUrl || "") || f.markers?.signIn) {
    return "login-required: upstream session recognize koreni, Google sign-in-e pathacche — session cookie incomplete/expired hote pare";
  }
  if (chain.finalPath === "/about" || f.markers?.aboutLanding) {
    return "public-landing: logged-in workspace asheni, /about landing esheche — session cookie upstream accept koreni";
  }
  if (f.markers?.captchaOrUnusual) return "blocked-unusual-traffic: Google automation/unusual-traffic block koreche";
  if (f.markers?.consent) return "consent-wall: Google consent page-e atke ache";
  if (f.status === 200 && f.markers?.workspace) return "ok: upstream workspace HTML diyeche, proxy root kaj korar kotha";
  if (f.status === 200) return "ok-200-no-workspace-marker: root 200 esheche kintu workspace marker HTML-e nai (SPA JS diye load hote pare), browser-e Flow Open diye verify koro";
  return `upstream-status-${f.status}: final status ${f.status}, chain-er location/title/marker dekho`;
}
async function flowDiagnostic(app, { compare = false, exitIp = true } = {}) {
  const proxy = publicOutboundProxy();
  const jar = diagJarFromSession(app);
  const out = {
    ok: true,
    at: new Date().toISOString(),
    app: { id: app.id, slot: app.serverSlot || null, name: app.name,
      connected: !!app.sessionEnc, cookieCountStored: app.cookieCount || 0,
      connectedAt: app.connectedAt || null, lastKeepaliveAt: app.lastKeepaliveAt || null },
    outboundProxy: proxy.configured
      ? { configured: true, protocol: proxy.protocol, source: proxy.source,
          host: proxy.host, port: proxy.port, hasPassword: proxy.hasPassword }
      : { configured: false, source: null },
    session: diagCookieSummary(jar),
    exitIp: null,
    chain: null,
    verdict: null,
  };
  if (exitIp) {
    try {
      const r = await outboundFetch("https://api.ipify.org?format=json", { headers: { accept: "application/json" } });
      const j = await r.json().catch(() => ({}));
      out.exitIp = j.ip || null;
      out.exitIpStatus = r.status;
    } catch (e) { out.exitIpError = e.cause?.message || e.message; }
  }
  out.chain = await diagChain(app, jar, {});
  out.verdict = diagVerdict(app, out.chain);
  if (compare) {
    // Alada kore bojha: (1) cookie chara proxy IP diye ki hoy,
    // (2) saved session direct (proxy bypass) IP diye ki hoy.
    const noCookieJar = { cookies: new Map(), seededAt: Date.now(), origins: [] };
    out.compare = {};
    out.compare.noCookiesViaProxy = await diagChain(app, noCookieJar, {});
    out.compare.noCookiesViaProxy.verdict = diagVerdict(app, out.compare.noCookiesViaProxy);
    const directJar = diagJarFromSession(app);
    out.compare.withSessionDirect = await diagChain(app, directJar, { bypassProxy: true });
    out.compare.withSessionDirect.verdict = diagVerdict(app, out.compare.withSessionDirect);
    try {
      const r = await outboundFetch("https://api.ipify.org?format=json",
        { headers: { accept: "application/json" }, bypassProxy: true });
      const j = await r.json().catch(() => ({}));
      out.compare.directExitIp = j.ip || null;
    } catch (e) { out.compare.directExitIpError = e.cause?.message || e.message; }
  }
  return out;
}

// ---------- demo target site (proves the flow without any real account) ----------
function demoPage(title, inner) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title><style>body{font-family:system-ui;background:#0f1220;color:#eef;display:grid;place-items:center;min-height:100vh;margin:0}
.card{background:#1a1f38;padding:40px;border-radius:20px;width:340px;text-align:center}input,button{width:100%;padding:14px;margin:8px 0;border-radius:10px;border:0;font-size:16px;box-sizing:border-box}
button{background:#7c5cff;color:#fff;font-weight:700;cursor:pointer}.big{font-size:28px;font-weight:800}</style></head>
<body><div class="card">${inner}</div></body></html>`;
}
function handleDemo(req, res, url) {
  const loggedIn = /(?:^|;\s*)demo_session=ok/.test(req.headers.cookie || "");
  if (url.pathname === "/demo" || url.pathname === "/demo/") {
    res.writeHead(302, { location: loggedIn ? "/demo/dashboard" : "/demo/login" });
    return res.end();
  }
  if (url.pathname === "/demo/login" && req.method === "GET") {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(demoPage("Demo Login", `<div class="big">Demo Site</div><p>Login koro (demo / demo123)</p>
      <form method="POST" action="/demo/login"><input name="u" placeholder="Username"><input name="p" type="password" placeholder="Password">
      <button>Login</button></form>`));
  }
  if (url.pathname === "/demo/login" && req.method === "POST") {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const params = new URLSearchParams(body);
      if (params.get("u") === "demo" && params.get("p") === "demo123") {
        res.writeHead(302, { location: "/demo/dashboard", "set-cookie": "demo_session=ok; Path=/demo; HttpOnly; Max-Age=86400" });
      } else {
        res.writeHead(302, { location: "/demo/login" });
      }
      res.end();
    });
    return;
  }
  if (url.pathname === "/demo/dashboard") {
    if (!loggedIn) { res.writeHead(302, { location: "/demo/login" }); return res.end(); }
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(demoPage("Demo Dashboard", `<div class="big">✅ Logged in!</div>
      <p>Tumi ekhon master session diye dhukecho.<br>Password/cookie tumi dekho ni.</p>
      <p>Counter: <b id="n">0</b></p><button onclick="document.getElementById('n').textContent=++window.c||(window.c=1)">Click kore test koro</button>
      <p><a style="color:#9db4ff" href="/demo/logout">Logout (demo)</a></p>`));
  }
  if (url.pathname === "/demo/logout") {
    res.writeHead(302, { location: "/demo/login", "set-cookie": "demo_session=; Path=/demo; Max-Age=0" });
    return res.end();
  }
  res.writeHead(404); res.end("not found");
}

// ---------- Studio generation jobs (queue, one at a time) ----------
const studioJobs = new Map();
let studioQueue = Promise.resolve();
// Worker bot progress: Studio % ekhan thekei ashe. Monotonic, done na hole 99 cap.
function setJobProgress(job, pct, stage) {
  const n = Math.max(0, Math.min(job.status === "done" ? 100 : 99, Math.round(Number(pct) || 0)));
  job.progress = Math.max(job.progress || 0, n);
  if (stage) job.stage = stage;
  job.updatedAt = new Date().toISOString();
  return job.progress;
}
const VIDEO_MODELS = ["Lower Priority", "Veo 3.1 - Lite [Lower Priority]", "Omni 1.2 Flash", "Veo 3.1 Fast", "Veo 3.1 Quality"];
const IMAGE_MODELS = ["Nano Banana 3", "Nano Banana 2.1", "Imagen 4"];
function normalizeModel(mode, model) {
  const list = mode === "video" ? VIDEO_MODELS : IMAGE_MODELS;
  const want = String(model || "").trim().toLowerCase();
  return list.find((m) => m.toLowerCase() === want) || list[0];
}
function normalizeDuration(d) { // Reelovio/Flow: shudhu 4/6/8 second
  const want = Number(d) || 8;
  return [4, 6, 8].reduce((a, b) => Math.abs(b - want) < Math.abs(a - want) ? b : a);
}
function normalizeResolution(mode, r) {
  const list = mode === "video" ? ["360p", "720p", "1080p"] : ["1K", "2K", "4K"];
  return list.find((x) => x.toLowerCase() === String(r || "").trim().toLowerCase()) || (mode === "video" ? "720p" : "2K");
}
function jobView(job) {
  const v = { id: job.id, status: job.status, progress: job.status === "done" ? 100 : (job.progress || 0),
    stage: job.stage || job.status, results: job.results || [], error: job.error || null,
    refunded: !!job.refunded, server: job.serverName || null, workerApp: job.workerApp || null, attempt: job.attempt || 0,
    mode: job.mode, count: job.count, model: job.model || null, aspect: job.aspect || null,
    duration: job.duration || null, resolution: job.resolution || null, submode: job.submode || null,
    createdAt: job.createdAt, updatedAt: job.updatedAt || job.createdAt };
  return { ...v, job: v }; // flat + nested: purono/new client duitai cholbe
}
function refundJob(job) {
  if (job.refunded || !(job.cost > 0) || job.username === "service" || job.username === "api") return false;
  const holder = job.username === db.admin?.username ? db.admin : db.users.find((x) => x.username === job.username);
  if (!holder) return false;
  holder.credits = (holder.credits || 0) + job.cost;
  creditTx(job.username, null, job.cost, "refund", job.id);
  job.refunded = true;
  return true;
}
function studioCredits(auth) {
  if (auth.role === "admin") { if (db.admin.credits == null) db.admin.credits = 45000; return db.admin; }
  const u = db.users.find((x) => x.id === auth.userId);
  if (u && u.credits == null) u.credits = 45000;
  return u;
}
function creditSettings() {
  if (!db.creditSettings) db.creditSettings = { video_5: 10, video_10: 15, video_15: 20, image_cost: 2 };
  return db.creditSettings;
}
function creditTx(username, actor, amount, kind, note) {
  if (!db.creditTx) db.creditTx = [];
  db.creditTx.unshift({ id: uid(), username, actor, amount, kind, note: note || "", at: new Date().toISOString() });
  db.creditTx = db.creditTx.slice(0, 1000);
}
function genRecord(job, status) {
  if (!db.generations) db.generations = [];
  let g = db.generations.find((x) => x.id === job.id);
  if (!g) { g = { id: job.id, username: job.username, mode: job.mode, cost: job.cost || 0, at: Date.now() }; db.generations.unshift(g); }
  g.status = status;
  db.generations = db.generations.slice(0, 1000);
}
// Backend server pool: jobs auto-switch to the least-loaded healthy server.
function studioServers() {
  if (!db.studioServers) {
    db.studioServers = [
      { id: "srv-1", name: "Server 1", active: true, activeJobs: 0, doneJobs: 0, failedJobs: 0, unhealthyUntil: 0 },
      { id: "srv-2", name: "Server 2", active: true, activeJobs: 0, doneJobs: 0, failedJobs: 0, unhealthyUntil: 0 },
      { id: "srv-3", name: "Server 3", active: true, activeJobs: 0, doneJobs: 0, failedJobs: 0, unhealthyUntil: 0 },
    ];
    saveDb();
  }
  return db.studioServers;
}
function pickStudioServer(excludeId) {
  const now = Date.now();
  const pool = studioServers().filter((s) => s.active && s.id !== excludeId && (s.unhealthyUntil || 0) < now && s.activeJobs < (s.maxJobs || 1));
  if (!pool.length) return null;
  pool.sort((a, b) => (a.activeJobs - b.activeJobs) || (a.doneJobs - b.doneJobs));
  return pool[0];
}
async function runStudioJob(job) {
  job.status = "queued"; job.progress = job.progress || 1; job.stage = "queued";
  job.startedAt = job.startedAt || new Date().toISOString(); setJobProgress(job, 1, "queued");
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    let server = pickStudioServer(attempt ? job.serverId : null);
    while (!server) { // all servers busy: wait in queue until one frees up
      job.status = "queued"; setJobProgress(job, 2, "queued — worker busy");
      await new Promise((r) => setTimeout(r, 1000));
      server = pickStudioServer(attempt ? job.serverId : null);
    }
    job.status = "running"; setJobProgress(job, 5, "worker browser khulche");
    job.serverId = server.id; job.serverName = server.name; job.attempt = attempt + 1;
    server.activeJobs++;
    try {
      await executeOnServer(job, server);
      if (!job.results || !job.results.length) throw new Error("Worker media ferot dey ni");
      server.doneJobs++;
      job.status = "done"; job.progress = 100; job.stage = "done"; job.updatedAt = new Date().toISOString();
      genRecord(job, "done"); saveDb();
      logEvent("studio-job", `${job.id} done on ${server.name} (attempt ${attempt + 1})`);
      return;
    } catch (e) {
      lastError = e;
      server.failedJobs++;
      server.unhealthyUntil = Date.now() + 60 * 1000; // 1 min cooldown, traffic switches away
      logEvent("studio-job", `${server.name} failed (${e.message}) — auto-switching server`);
      if (e.nonRetryable) break; // access/login nai: same account e 3 bar try kore labh nai
    } finally {
      server.activeJobs = Math.max(0, server.activeJobs - 1);
      saveDb();
    }
  }
  job.status = "failed"; job.stage = "failed"; job.updatedAt = new Date().toISOString();
  job.error = lastError ? lastError.message : "Generation failed";
  genRecord(job, "failed");
  refundJob(job); // ekbar-i refund, jobView.refunded diye client jante parbe
  saveDb();
}



// Visible prompt box khuje ber kore. g-recaptcha-response hidden textarea
// kokhonoi na — age generic `textarea` selector .last() diye otai dhore
// 60s visible-wait timeout khaito. Candidate score: placeholder/aria-label
// e prompt-jatio word > contenteditable > boro/nicher box.
async function findPromptBox(page, timeoutMs = 60000) {
  const SEL = 'textarea:not(.g-recaptcha-response):not([name="g-recaptcha-response"]):not([id^="g-recaptcha"]), [contenteditable="true"], [role="textbox"]';
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const cands = page.locator(SEL);
    const n = await cands.count().catch(() => 0);
    let best = null, bestScore = -1;
    for (let i = 0; i < n; i++) {
      const el = cands.nth(i);
      const info = await el.evaluate((e) => {
        const r = e.getBoundingClientRect();
        const cs = getComputedStyle(e);
        return {
          w: r.width, h: r.height, y: r.top,
          hidden: cs.display === "none" || cs.visibility === "hidden" || Number(cs.opacity) === 0,
          disabled: !!e.disabled || e.getAttribute("aria-disabled") === "true",
          recaptcha: /g-recaptcha/i.test(`${e.className || ""} ${e.id || ""} ${e.name || ""}`),
          text: `${e.placeholder || ""} ${e.getAttribute("aria-label") || ""} ${e.getAttribute("data-placeholder") || ""}`,
          editable: e.isContentEditable || e.tagName === "TEXTAREA",
        };
      }).catch(() => null);
      if (!info || info.hidden || info.disabled || info.recaptcha || !info.editable) continue;
      if (info.w < 80 || info.h < 16) continue; // chhoto/hidden box na
      if (!(await el.isVisible().catch(() => false))) continue;
      let score = Math.min(info.w, 900) / 10 + Math.max(0, info.y) / 50;
      if (/prompt|describe|create|what should|message|type/i.test(info.text)) score += 500;
      if (score > bestScore) { bestScore = score; best = el; }
    }
    if (best) return best;
    await page.waitForTimeout(1000);
  }
  throw new Error("Flow prompt box pawa jayni (visible textarea/contenteditable nai) — page load/workspace check koro");
}

// Generated media server-e download kore website thekei serve koro —
// Flow-er temporary URL expire holeo result thakbe. Download fail hole
// original URL-i ferot (job fail na).
const MEDIA_DIR = path.join(DATA_DIR, "media");
async function rehostResults(job, urls) {
  const out = [];
  for (let i = 0; i < urls.length; i++) {
    const src = urls[i];
    try {
      const dl = await outboundFetch(src, { headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" } });
      if (!dl.ok) throw new Error("HTTP " + dl.status);
      const buf = Buffer.from(await dl.arrayBuffer());
      if (buf.length < 1024) throw new Error("media khub chhoto");
      const ct = dl.headers.get("content-type") || "";
      const ext = /mp4|video/.test(ct) || /\.mp4/i.test(src) ? "mp4"
        : /png/.test(ct) ? "png" : /webp/.test(ct) ? "webp" : "jpg";
      fs.mkdirSync(MEDIA_DIR, { recursive: true });
      const name = `${job.id}-${i}.${ext}`;
      fs.writeFileSync(path.join(MEDIA_DIR, name), buf);
      out.push(`/api/studio/media/${name}`);
    } catch { out.push(src); }
  }
  return out;
}

async function executeFlowWorker(job, app) { // Flow/Reelovio UI worker: saved session browser
  setJobProgress(job, 8, "worker browser khulche");
  const br = await getBrowser();
  const context = await makeContext(br, { viewport: { width: 1440, height: 950 }, storageState: decryptJSON(app.sessionEnc) });
  try {
    const page = await context.newPage();
    setJobProgress(job, 12, "Flow khulche (saved session)");
    await page.goto(app.url || "https://flow.google.com/", { waitUntil: "domcontentloaded", timeout: 90000 });
    await page.waitForTimeout(6000);
    const landingText = await page.evaluate(() => document.body.innerText).catch(() => "");
    if (/\/unavailable/.test(page.url()) || /don't have access to Flow/i.test(landingText)) {
      const e = new Error("Flow access nai ei account/IP te (/unavailable) — session thik thakleo Google access dicche na");
      e.nonRetryable = true; e.beforeGenerate = true; throw e;
    }
    if (/__rv_login|accounts\.google\.com|\/signin/i.test(page.url()) ||
        (/\/about/.test(page.url()) && /create with google flow|sign in/i.test(landingText) && !/what should we create/i.test(landingText))) {
      const e = new Error("Reelovio/Flow session login nai — admin abar login kore session save koro");
      e.nonRetryable = true; e.beforeGenerate = true; throw e;
    }
    setJobProgress(job, 20, "Flow workspace ready, new project");
    // New project (own project per job)
    for (const t of [/new project/i, /create project/i, /\+.*project/i]) {
      const b = page.getByText(t).first();
      if (await b.isVisible().catch(() => false)) { await b.click().catch(() => {}); break; }
    }
    await page.waitForTimeout(5000);
    setJobProgress(job, 28, "project ready");
    // Media size shoho: chhoto thumbnail/icon result hisebe dhora hobe na.
    const mediaList = async () => (await page.evaluate(() =>
      [...document.querySelectorAll("video,img,source,a[href]")].map((e) => ({
        u: e.currentSrc || e.src || e.href,
        w: e.naturalWidth || e.videoWidth || e.clientWidth || 0,
        h: e.naturalHeight || e.videoHeight || e.clientHeight || 0,
      })).filter((m) => m.u && /^https?:/.test(m.u) && !/icon|logo|avatar|emoji/i.test(m.u)))
      .catch(() => []));
    const before = (await mediaList()).map((m) => m.u);
    // Reference images upload
    if (job.refs && job.refs.length) { setJobProgress(job, 32, "reference upload");
      const files = job.refs.map((r, i) => {
        const m = String(r).match(/^data:(image\/\w+);base64,(.*)$/);
        return m ? { name: `ref${i}.png`, mimeType: m[1], buffer: Buffer.from(m[2], "base64") } : null;
      }).filter(Boolean);
      const input = page.locator('input[type="file"]').first();
      if (files.length && await input.count()) await input.setInputFiles(files).catch(() => {});
      await page.waitForTimeout(4000);
    }
    // Settings mirror: aspect, duration (nearest Reelovio 4/6/8), count
    const clickText = async (re) => {
      const el = page.getByText(re, { exact: false }).first();
      if (await el.isVisible().catch(() => false)) await el.click().catch(() => {});
      await page.waitForTimeout(700);
    };
    setJobProgress(job, 38, "settings mirror");
    // settings panel bondho thakle kholar chesta (model/aspect vitore thake)
    for (const sel of ['[aria-label*="settings" i]', '[aria-label*="model" i]']) {
      const el = page.locator(sel).first();
      if (await el.isVisible().catch(() => false)) { await el.click().catch(() => {}); await page.waitForTimeout(800); break; }
    }
    await clickText(job.mode === "video" ? /^video$/i : /^image$/i);
    if (job.mode === "video" && job.submode) await clickText(new RegExp("^" + job.submode + "$", "i"));
    // Model hubuhu: Studio te jeta select, Reelovio/Flow teo setai.
    // Age model menu kholar chesta, tarpor exact option click.
    const modelPatterns = {
      "Lower Priority": /lower priority/i,
      "Veo 3.1 - Lite [Lower Priority]": /veo 3\.1.*lite|lower priority/i,
      "Omni 1.2 Flash": /omni.*flash/i,
      "Veo 3.1 Fast": /veo 3\.1.*fast/i,
      "Veo 3.1 Quality": /veo 3\.1.*quality/i,
      "Nano Banana 3": /nano banana 3/i,
      "Nano Banana 2.1": /nano banana 2/i,
      "Imagen 4": /imagen 4/i,
    };
    const modelRe = modelPatterns[job.model] || new RegExp(String(job.model || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
    for (const sel of ['[aria-label*="model" i]', 'button:has-text("Lower Priority")', 'button:has-text("Omni")', 'button:has-text("Veo")', 'button:has-text("Nano Banana")', 'button:has-text("Imagen")']) {
      const el = page.locator(sel).first();
      if (await el.isVisible().catch(() => false)) { await el.click().catch(() => {}); await page.waitForTimeout(700); break; }
    }
    await clickText(modelRe);
    if (job.aspect) await clickText(new RegExp("^" + job.aspect.replace(":", "\\s*:\\s*") + "$"));
    if (job.resolution) await clickText(new RegExp("^" + String(job.resolution).replace(/([pk])$/i, "\\s*$1") + "$", "i"));
    if (job.mode === "video") {
      const d = normalizeDuration(job.duration); // 4/6/8 hubuhu
      job.duration = d;
      let durOk = false;
      const durBtn = page.getByText(new RegExp(`^${d}s$|^${d} ?sec(ond)?s?$`, "i")).first();
      if (await durBtn.isVisible().catch(() => false)) { await durBtn.click().catch(() => {}); durOk = true; await page.waitForTimeout(700); }
      if (!durOk) {
        const slider = page.locator('input[type="range"]').first();
        if (await slider.isVisible().catch(() => false)) {
          await slider.evaluate((el, v) => {
            el.value = String(v);
            el.dispatchEvent(new Event("input", { bubbles: true }));
            el.dispatchEvent(new Event("change", { bubbles: true }));
          }, d).catch(() => {});
        }
      }
    }
    setJobProgress(job, 46, "settings done, prompt dicche");
    await clickText(new RegExp(`^x${job.count}$`, "i"));
    // Prompt
    const box = await findPromptBox(page, 60000); // visible Flow prompt, g-recaptcha hidden textarea bad
    await box.click();
    const finalPrompt = job.prompt; // direct form, no sajano
    await box.fill(finalPrompt).catch(async () => { await page.keyboard.type(finalPrompt); });
    await page.waitForTimeout(600);
    const typed = await box.evaluate((el) => el.value ?? el.innerText ?? "").catch(() => "");
    if (!String(typed).includes(finalPrompt.slice(0, 60))) {
      await box.click(); await page.keyboard.press("Control+A"); await page.keyboard.type(finalPrompt);
      await page.waitForTimeout(600);
    }
    setJobProgress(job, 52, "prompt ready, generate");
    // Generate: button click, na hole Enter. Click-er por generating
    // shuru na hole (prompt box-e text roye geche, % nai) ekbar Enter retry.
    let clicked = false;
    for (const t of [/^generate$/i, /generate/i, /^create$/i]) {
      const b = page.getByRole("button", { name: t }).last();
      if (await b.isVisible().catch(() => false)) { await b.click().catch(() => {}); clicked = true; break; }
    }
    if (!clicked) await page.keyboard.press("Enter");
    job._generateClicked = true; // er por fail hole onno account-e auto-retry na (double generation)
    setJobProgress(job, 56, "generating");
    await page.waitForTimeout(4000);
    const afterClick = await page.evaluate(() => document.body.innerText.slice(0, 4000)).catch(() => "");
    if (!/generating|\d{1,3}\s*%|queue/i.test(afterClick)) {
      await box.click().catch(() => {});
      await page.keyboard.press("Enter").catch(() => {});
      await page.waitForTimeout(3000);
    }
    db.workerDebug = { at: new Date().toISOString(), url: page.url(),
      text: await page.evaluate(() => document.body.innerText.slice(0, 2000)).catch(() => ""),
      media: (await mediaList()).map((m) => m.u) };
    saveDb();
    const genStart = Date.now();
    const deadline = genStart + 10 * 60 * 1000;
    const expectedMs = job.mode === "video" ? 3 * 60 * 1000 : 60 * 1000;
    while (Date.now() < deadline) {
      await page.waitForTimeout(3000);
      const pageText = await page.evaluate(() => document.body.innerText.slice(0, 4000)).catch(() => "");
      if (/don't have access to Flow/i.test(pageText) || /\/unavailable/.test(page.url())) {
        const e = new Error("Flow access nai ei account/IP te (/unavailable)"); e.nonRetryable = true; throw e;
      }
      if (/unusual activity|generation failed|something went wrong/i.test(pageText) && Date.now() - genStart > 20000) {
        throw new Error("Flow generation fail koreche: " + pageText.match(/.{0,60}(unusual activity|generation failed|something went wrong).{0,60}/i)[0].trim());
      }
      // Flow nijer % dekhale setai, na hole time-based asymptotic % (99 cap, done hole 100)
      const realPct = [...pageText.matchAll(/(\d{1,3})\s*%/g)].map((m) => Number(m[1])).filter((n) => n > 0 && n < 100);
      const timePct = 56 + Math.round(43 * (1 - Math.exp(-(Date.now() - genStart) / expectedMs)));
      setJobProgress(job, realPct.length ? Math.max(56, Math.min(99, Math.max(...realPct))) : timePct, "generating");
      const fresh = (await mediaList()).filter((m) => !before.includes(m.u));
      const wanted = (job.mode === "video"
        ? fresh.filter((m) => /\.mp4|video/i.test(m.u))
        : fresh.filter((m) => !/\.mp4/i.test(m.u) && (m.w >= 300 || m.h >= 300)))
        .map((m) => m.u);
      if (wanted.length >= Math.min(job.count, 1)) {
        setJobProgress(job, 99, "media ready, download kore website e pathacche");
        job.sourceResults = wanted.slice(0, job.count);
        job.results = await rehostResults(job, job.sourceResults);
        return;
      }
    }
    throw new Error("Flow worker timeout — media asheni, credit refund hobe");
  } finally { await context.close().catch(() => {}); }
}

const workerPool = new Map(); // ek user = ek worker, browser khola thake
async function getWorkerPage(job, app) {
  const key = job.username || "default";
  let w = workerPool.get(key);
  const proxyKey = JSON.stringify(playwrightProxy() || null);
  if (w && w.proxyKey !== proxyKey) { // exit IP bodleche: purono context cholbe na
    workerPool.delete(key);
    await w.context.close().catch(() => {});
    w = null;
  }
  if (w && !w.page.isClosed()) return w.page;
  const br = await getBrowser();
  const context = await makeContext(br, { viewport: { width: 1280, height: 900 }, storageState: decryptJSON(app.sessionEnc) });
  const page = await context.newPage();
  await page.goto(app.url || "https://muse.ai/", { waitUntil: "domcontentloaded", timeout: 60000 });
  workerPool.set(key, { context, page, proxyKey });
  return page;
}
async function executeOnServer(job, server) {
  // Muse worker: our logged-in Muse account makes the media and sends it back.
  // Routing: age Reelovio session (user order), tarpor Google Flow, tarpor Muse.
  const reelovio = db.apps.find((a) => a.sessionEnc && (/reelovio/i.test(a.name) || /reelovio\.com/i.test(a.url || "")));
  // Candidate order: Reelovio (user order) → ready Flow Server 1/2/3
  // (cookie beshi age) → durbol Online server. Generate click-er AGE
  // fail hole (login/access/prompt box) porer candidate try hoy — ek
  // account atke thakleo Online Server 1 diye video hobe. Generate
  // click-er por fail hole retry na (double generation/credit bachate).
  const flowApps = sortFlowServers(db.apps.filter((a) => a.sessionEnc &&
    (a.kind === "flow" || /flow\.google\.com/i.test(a.url || ""))));
  const candidates = [...(reelovio ? [reelovio] : []), ...flowApps]
    .filter((a, i, arr) => arr.findIndex((x) => x.id === a.id) === i);
  if (candidates.length) {
    let lastErr = null;
    for (const cand of candidates) {
      job._generateClicked = false;
      job.workerApp = cand.kind === "flow" ? `Server ${cand.serverSlot}` : cand.name;
      try { return await executeFlowWorker(job, cand); }
      catch (e) {
        lastErr = e;
        if (job._generateClicked) throw e;
        logEvent("studio-job", `${job.workerApp} generate-er age fail (${e.message}) — porer server try`);
        setJobProgress(job, Math.max(job.progress || 0, 10), "onno server try hocche");
      }
    }
    throw lastErr;
  }
  const app = db.apps.find((a) => /muse/i.test(a.name) && a.sessionEnc) ||
              db.apps.find((a) => a.sessionEnc);
  if (!app) { const e = new Error("Worker account connect kora nai — admin age login kore session save korbe"); e.nonRetryable = true; throw e; }
  setJobProgress(job, 12, "worker browser khulche");
  try {
    const page = await getWorkerPage(job, app);
    // notun chat jor kore kholo
    for (const sel of ['text=/new chat/i', '[aria-label*="New chat" i]', 'a[href="/"]']) {
      const el = page.locator(sel).first();
      if (await el.isVisible().catch(() => false)) { await el.click().catch(() => {}); break; }
    }
    await page.waitForTimeout(3000);
    const box = await findPromptBox(page, 60000); // visible chat box, hidden textarea bad
    const mediaList = () => page.evaluate(() =>
      [...document.querySelectorAll("video,img")].map((e) => ({
        src: e.currentSrc || e.src,
        w: e.naturalWidth || e.videoWidth || e.clientWidth || 0,
      })).filter((m) => m.src && m.w >= 300 && !/icon|logo|avatar|emoji/i.test(m.src)));
    const before = (await mediaList()).map((m) => m.src);
    const kind = job.mode === "video" ? "video" : "image";
    const instruction =
      `Amar website theke pathano command: flow.reelovio.com e giye thik ei prompt diye ${kind} banao, prompt hubuhu use koro, kichu sajabe na: "${job.prompt}". ` +
      `Settings hubuhu: aspect ${job.aspect || "16:9"}${job.mode === "video" ? `, duration ${normalizeDuration(job.duration)} seconds (4/6/8 er moddhe), resolution ${job.resolution || "720p"}, ${job.submode || "ingredients"} mode` : `, resolution ${job.resolution || "2K"}`}, ` +
      `count x${job.count}, model ${job.model} (thik ei model tai select korbe). ` +
      `Video/image ready hole sathe sathe download kore ei chat e pathiye dao. Shudhu generated ${kind} tai pathao.`;
    for (let attempt = 0; attempt < 2; attempt++) {
      await box.click();
      await box.fill(instruction).catch(async () => { await page.keyboard.type(instruction); });
      await page.keyboard.press("Enter");
      await page.waitForTimeout(8000);
      const sent = await page.evaluate((t) => document.body.innerText.includes(t.slice(0, 40)), instruction).catch(() => false);
      if (sent) break;
      if (attempt === 1) throw new Error("Worker prompt pathate pareni — chat box e prompt jayni");
    }
    setJobProgress(job, 52, "prompt pathano hoyeche, generating");
    await page.waitForTimeout(7000);
    db.workerDebug = {
      at: new Date().toISOString(), url: page.url(),
      text: (await page.evaluate(() => document.body.innerText.slice(0, 2000)).catch(() => "")),
      media: await mediaList().catch(() => []),
    };
    saveDb();
    const genStart = Date.now();
    const deadline = genStart + 8 * 60 * 1000;
    while (Date.now() < deadline) {
      await page.waitForTimeout(3000);
      setJobProgress(job, 52 + Math.round(47 * (1 - Math.exp(-(Date.now() - genStart) / (3 * 60 * 1000)))), "generating");
      const media = (await mediaList()).map((m) => m.src);
      const fresh = media.filter((u) => !before.includes(u) && /^https?:/.test(u));
      const wanted = job.mode === "video"
        ? fresh.filter((u) => /\.mp4|video/i.test(u))
        : fresh.filter((u) => !/\.mp4/i.test(u));
      if (wanted.length) { job.results = wanted.slice(0, job.count); setJobProgress(job, 99, "media ready"); return; }
    }
    throw new Error("Muse worker timeout — media asheni");
  } catch (e) { throw e; } // browser khola thakbe, porer job e same worker
}

// Cookie stable keepalive: connected server-er session refresh kore save rakhe.
// Login/unavailable page-e gele ba cookie kome gele purono session overwrite
// kore na, error card-e dekhay. Start-er 60s pore prothom run (deploy-er por
// Server 1/2 Online + keepalive time fresh thake), tarpor proti 15 minute.
const KEEPALIVE_MS = Number(process.env.KEEPALIVE_MS || 15 * 60 * 1000);
let keepaliveRunning = false;
async function keepaliveOnce() {
  if (keepaliveRunning) return;
  keepaliveRunning = true;
  try {
    for (const app of db.apps.filter((a) => a.sessionEnc)) {
      let ctx;
      try {
        const br = await getBrowser();
        ctx = await makeContext(br, { storageState: decryptJSON(app.sessionEnc) });
        const pg = await ctx.newPage();
        await pg.goto(app.url, { waitUntil: "domcontentloaded", timeout: 45000 }).catch(() => {});
        await pg.waitForTimeout(3000);
        const state = await ctx.storageState();
        const bodyText = await pg.evaluate(() => document.body.innerText.slice(0, 2000)).catch(() => "");
        const loggedOut = /accounts\.google\.com|__rv_login|\/login|signin|\/unavailable/i.test(pg.url()) ||
          /don't have access to Flow/i.test(bodyText);
        if (!loggedOut && state.cookies.length >= Math.max(1, (app.cookieCount || 0) - 2)) {
          app.sessionEnc = encryptJSON(state);
          app.cookieCount = state.cookies.length;
          app.lastKeepaliveAt = new Date().toISOString();
          app.lastKeepaliveError = null;
          clearProxyJars(app.id); // notun cookie diye proxy jar reseed hobe
        } else {
          app.lastKeepaliveError = loggedOut ? "session login/access nai" : "cookie kome geche, purono session rakha hoyeche";
        }
        saveDb();
      } catch (e) {
        app.lastKeepaliveError = String(e.message || e).slice(0, 160);
        saveDb();
      } finally { if (ctx) await ctx.close().catch(() => {}); }
    }
  } finally { keepaliveRunning = false; }
}
if (KEEPALIVE_MS > 0) {
  setTimeout(() => keepaliveOnce().catch(() => {}), 60 * 1000);
  setInterval(keepaliveOnce, KEEPALIVE_MS);
}

// ---------- main server ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const p = url.pathname;
  try {
    if (p.startsWith("/proxy/")) { if (await handleProxy(req, res, url)) return; }
    if (ENABLE_DEMO && p.startsWith("/demo")) return handleDemo(req, res, url);

    if (p === "/api/health") return sendJson(res, 200, { ok: true, liveSessions: liveSessions.size, maxSessions: MAX_SESSIONS,
        outboundProxy: (() => { const pr = publicOutboundProxy(); return { configured: pr.configured, protocol: pr.protocol || null }; })(),
        flowServers: ensureFlowServers().map((a) => ({ slot: a.serverSlot, connected: !!a.sessionEnc, ready: flowServerReady(a), cookieCount: a.cookieCount || 0, lastKeepaliveAt: a.lastKeepaliveAt || null, status: a.sessionEnc ? "online" : "offline" })) });

    if (p === "/api/my-project" && req.method === "POST") {
      const auth = authFromReq(req); if (!auth) return sendJson(res, 401, { error: "login" });
      const b = await readBody(req);
      const project = String(b.project || "").slice(0, 80);
      const appId = String(b.appId || "");
      db.userProjectsByApp = db.userProjectsByApp || {};
      const lk = auth.username + "|" + appId;
      const list = db.userProjectsByApp[lk] = db.userProjectsByApp[lk] || [];
      if (project && appId) {
        db.projectOwners = db.projectOwners || {};
        const key = appId + "|" + project;
        if (db.projectOwners[key] && db.projectOwners[key] !== auth.username)
          return sendJson(res, 403, { error: "Ei project tomar na" });
        db.projectOwners[key] = auth.username;
        if (!list.includes(project)) list.push(project);
      }
      saveDb(); return sendJson(res, 200, { ok: true, mine: list });
    }
    if (p === "/flow" || p === "/flow/") {
      const auth = authFromReq(req);
      if (!auth) { res.writeHead(302, { location: "/" }); return res.end(); }
      const slot = Number(url.searchParams.get("server"));
      if (slot) {
        db.userServer = db.userServer || {};
        db.userServer[auth.username] = slot; saveDb();
      }
      const app = pickFlowServer(auth);
      if (!app) {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        return res.end(`<!doctype html><meta charset="utf-8"><title>Flow Server</title>
<body style="font-family:system-ui;background:#0b0e1a;color:#eef1ff;display:grid;place-items:center;min-height:100vh;margin:0">
<div style="max-width:480px;padding:32px;text-align:center"><h1>🎬 Google Flow</h1>
<p>Server 1 / 2 / 3 — ekhono kono server connected na.</p>
<p style="color:#9aa7d0">Admin prottek server-e Connect ba Cookie import korlei login korei Flow open hobe.</p>
<p><a style="color:#00c2a8" href="/?dashboard=1">Dashboard</a></p></div></body>`);
      }
      res.writeHead(302, { location: `/proxy/${app.id}/` });
      return res.end();
    }
    if (p === "/api/flow/servers" && req.method === "GET") {
      const auth = authFromReq(req); if (!auth) return sendJson(res, 401, { error: "login" });
      return sendJson(res, 200, { servers: ensureFlowServers().map((a) => publicFlowServer(a, auth)),
        model: "Lower Priority", selected: (db.userServer || {})[auth.username] || null });
    }
    if (p === "/api/flow/select" && req.method === "POST") {
      const auth = authFromReq(req); if (!auth) return sendJson(res, 401, { error: "login" });
      const b = await readBody(req);
      const app = ensureFlowServers().find((a) => a.serverSlot === Number(b.slot) || a.id === b.serverId);
      if (!app) return sendJson(res, 404, { error: "Server pawa jayni" });
      db.userServer = db.userServer || {};
      db.userServer[auth.username] = app.serverSlot; saveDb();
      return sendJson(res, 200, { ok: true, server: publicFlowServer(app, auth), proxyUrl: `/proxy/${app.id}/` });
    }
    if (p === "/api/me") {
      const auth = authFromReq(req);
      return sendJson(res, 200, {
        setupNeeded: !db.admin,
        username: auth ? auth.username : null,
        role: auth ? auth.role : null,
        credits: auth ? (studioCredits(auth)?.credits ?? 0) : 0,
        user: auth ? { username: auth.username, role: auth.role } : null,
      });
    }
    if (p === "/api/setup" && req.method === "POST") {
      if (db.admin) return sendJson(res, 409, { error: "Admin already ache — login koro" });
      const b = await readBody(req);
      if (!b.username || !b.password || b.password.length < 6) return sendJson(res, 400, { error: "Username + kompokkhe 6 character password dao" });
      db.admin = { username: String(b.username).trim(), hash: hashPassword(b.password) };
      saveDb();
      const token = createPortalSession({ role: "admin", username: db.admin.username });
      logEvent("setup", `Admin created: ${db.admin.username}`);
      return sendJson(res, 201, { ok: true }, { "set-cookie": sessionCookie(token) });
    }
    if (p === "/api/login" && req.method === "POST") {
      const ip = req.socket.remoteAddress || "?";
      if (loginRateLimited(ip)) return sendJson(res, 429, { error: "Onekbar try hoyeche — 10 minute pore abar" });
      const b = await readBody(req);
      const username = String(b.username || "").trim();
      if (db.admin && username === db.admin.username && verifyPassword(b.password || "", db.admin.hash)) {
        const token = createPortalSession({ role: "admin", username });
        logEvent("login", `Admin login: ${username}`);
        return sendJson(res, 200, { ok: true, role: "admin" }, { "set-cookie": sessionCookie(token) });
      }
      const u = db.users.find((x) => x.username === username);
      if (u && verifyPassword(b.password || "", u.hash)) {
        if (!u.active || u.banned) return sendJson(res, 403, { error: "Account off kora ache — admin er sathe kotha bolo" });
        if (u.expiresAt && new Date(u.expiresAt) < new Date()) return sendJson(res, 403, { error: "Meyad shesh — renew korte admin ke bolo" });
        const token = createPortalSession({ role: u.role || "user", username, userId: u.id });
        logEvent("login", `User login: ${username}`);
        return sendJson(res, 200, { ok: true, role: u.role || "user" }, { "set-cookie": sessionCookie(token) });
      }
      return sendJson(res, 401, { error: "Username/password bhul" });
    }
    if (p === "/api/logout" && req.method === "POST") {
      const auth = authFromReq(req);
      if (auth) for (const [id, s] of liveSessions) if (s.username === auth.username) await closeBrowserSession(id);
      return sendJson(res, 200, { ok: true }, { "set-cookie": "portal_session=; Path=/; HttpOnly; Max-Age=0; SameSite=Lax" });
    }

    // service jobs: credit-system Worker -> our logged-in browser account worker
        // ---- Muse Worker API: logged-in Muse account generates via API key ----
    if (p.startsWith("/api/v1/")) {
      const key = String(req.headers.authorization || "").replace(/^Bearer\s+/i, "") || req.headers["x-api-key"];
      const keys = db.apiKeys || [];
      if (!key || !(keys.includes(key) || (process.env.API_KEY && key === process.env.API_KEY)))
        return sendJson(res, 401, { error: "Bad API key" });
      if (p === "/api/v1/generate" && req.method === "POST") {
        const b = await readBody(req);
        const prompt = String(b.prompt || "").trim();
        if (!prompt) return sendJson(res, 400, { error: "prompt required" });
        const mode = b.mode === "video" ? "video" : "image";
        const job = { id: "job-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
          username: "api", prompt, mode,
          count: Math.max(1, Math.min(4, Math.round(b.count || 1))),
          model: normalizeModel(mode, b.model), aspect: b.aspect || (mode === "video" ? "16:9" : "9:16"),
          duration: mode === "video" ? normalizeDuration(b.duration) : null,
          resolution: normalizeResolution(mode, b.resolution), submode: b.submode || null, cost: 0,
          refs: Array.isArray(b.refs) ? b.refs.filter((r) => typeof r === "string" && r.startsWith("data:image")).slice(0, 5) : [],
          status: "queued", progress: 1, stage: "queued", results: [], createdAt: new Date().toISOString() };
        studioJobs.set(job.id, job);
        runStudioJob(job).catch((e) => { job.status = "failed"; job.stage = "failed"; job.error = e.message; refundJob(job); saveDb(); });
        return sendJson(res, 201, jobView(job));
      }
      const jm = p.match(/^\/api\/v1\/jobs\/([^/]+)$/);
      if (jm && req.method === "GET") {
        const job = studioJobs.get(jm[1]);
        if (!job) return sendJson(res, 404, { error: "Job pawa jayni" });
        return sendJson(res, 200, jobView(job));
      }
      return sendJson(res, 404, { error: "Not found" });
    }
if (p.startsWith("/api/service/jobs")) {
      if (!process.env.SERVICE_TOKEN || req.headers["x-service-token"] !== process.env.SERVICE_TOKEN)
        return sendJson(res, 403, { error: "Bad service token" });
      if (p === "/api/service/jobs" && req.method === "POST") {
        const b = await readBody(req);
        const prompt = String(b.prompt || "").trim();
        if (!prompt) return sendJson(res, 400, { error: "Prompt dao" });
        const count = Math.max(1, Math.min(4, Math.round(b.count || 1)));
        const mode = b.mode === "video" ? "video" : "image";
        const job = { id: "job-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
          username: "service", prompt, mode, count,
          model: normalizeModel(mode, b.model), aspect: b.aspect || "9:16",
          duration: mode === "video" ? normalizeDuration(b.duration) : null,
          resolution: normalizeResolution(mode, b.resolution), submode: b.submode || null, cost: 0,
          refs: Array.isArray(b.refs) ? b.refs.filter((r) => typeof r === "string" && r.startsWith("data:image")).slice(0, 5) : [],
          status: "queued", progress: 1, stage: "queued", results: [], createdAt: new Date().toISOString() };
        studioJobs.set(job.id, job);
        runStudioJob(job).catch((e) => { job.status = "failed"; job.stage = "failed"; job.error = e.message; refundJob(job); saveDb(); });
        return sendJson(res, 201, jobView(job));
      }
      const sm = p.match(/^\/api\/service\/jobs\/([^/]+)$/);
      if (sm && req.method === "GET") {
        const job = studioJobs.get(sm[1]);
        if (!job) return sendJson(res, 404, { error: "Job pawa jayni" });
        return sendJson(res, 200, jobView(job));
      }
      return sendJson(res, 404, { error: "Not found" });
    }

    // everything below needs login
    const auth = authFromReq(req);
    if (p.startsWith("/api/")) {
      if (!auth) return sendJson(res, 401, { error: "Age login koro" });
      const isAdmin = auth.role === "admin";
      const isReseller = auth.role === "reseller";
      if (p === "/api/me" && req.method === "GET") {
        const holder = studioCredits(auth);
        return sendJson(res, 200, { username: auth.username, role: auth.role, credits: holder ? holder.credits : 0 });
      }

      if (p === "/api/apps" && req.method === "GET") {
        let apps = db.apps;
        if (!isAdmin) {
          const u = db.users.find((x) => x.id === auth.userId);
          apps = apps.filter((a) => a.kind === "flow" || (u?.appIds || []).includes(a.id));
        }
        return sendJson(res, 200, { apps: apps.map(publicApp) });
      }

      if (p === "/api/studio/servers" && req.method === "GET") {
        if (!isAdmin) return sendJson(res, 403, { error: "Shudhu admin" });
        return sendJson(res, 200, { servers: studioServers() });
      }
      if (p === "/api/studio/servers" && req.method === "POST") {
        if (!isAdmin) return sendJson(res, 403, { error: "Shudhu admin" });
        const b = await readBody(req);
        const s = { id: "srv-" + Date.now().toString(36), name: String(b.name || "Server").slice(0, 60),
          appId: b.appId || null, active: true, activeJobs: 0, doneJobs: 0, failedJobs: 0, unhealthyUntil: 0 };
        studioServers().push(s); saveDb();
        return sendJson(res, 201, { server: s });
      }
      const srvMatch = p.match(/^\/api\/studio\/servers\/([^/]+)$/);
      if (srvMatch && req.method === "PUT") {
        if (!isAdmin) return sendJson(res, 403, { error: "Shudhu admin" });
        const s = studioServers().find((x) => x.id === srvMatch[1]);
        if (!s) return sendJson(res, 404, { error: "Server pawa jayni" });
        const b = await readBody(req);
        if (b.name) s.name = String(b.name).slice(0, 60);
        if (typeof b.active === "boolean") s.active = b.active;
        if (b.appId !== undefined) s.appId = b.appId;
        saveDb();
        return sendJson(res, 200, { server: s });
      }

      const mediaMatch = p.match(/^\/api\/studio\/media\/([A-Za-z0-9._-]+)$/);
      if (mediaMatch && req.method === "GET") {
        const file = path.join(MEDIA_DIR, path.basename(mediaMatch[1]));
        if (!fs.existsSync(file)) return sendJson(res, 404, { error: "Media pawa jayni" });
        const ext = path.extname(file).toLowerCase();
        const type = ext === ".mp4" ? "video/mp4" : ext === ".png" ? "image/png" : ext === ".webp" ? "image/webp" : "image/jpeg";
        const stat = fs.statSync(file);
        const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || "");
        if (range && ext === ".mp4") { // video seek/play-er jonno range support
          const start = range[1] ? Number(range[1]) : 0;
          const end = range[2] ? Math.min(Number(range[2]), stat.size - 1) : stat.size - 1;
          res.writeHead(206, { "content-type": type, "accept-ranges": "bytes",
            "content-range": `bytes ${start}-${end}/${stat.size}`, "content-length": end - start + 1 });
          return fs.createReadStream(file, { start, end }).pipe(res);
        }
        res.writeHead(200, { "content-type": type, "content-length": stat.size, "accept-ranges": "bytes" });
        return fs.createReadStream(file).pipe(res);
      }
      if (p === "/api/studio/upscale" && req.method === "GET") {
        const src = url.searchParams.get("url") || "";
        const scale = Math.min(4, Math.max(2, Number(url.searchParams.get("scale")) || 2));
        const localMedia = src.match(/^\/api\/studio\/media\/([A-Za-z0-9._-]+)$/);
        if (!/^https?:\/\//.test(src) && !localMedia) return sendJson(res, 400, { error: "url dao" });
        const { spawn } = require("child_process");
        const isVideo = /\.mp4|video/i.test(src);
        // ffmpeg direct URL fetch korle outbound proxy bypass hoto (Railway
        // IP leak). Age outboundFetch diye namiye local file theke chalao.
        // Rehost kora media hole server-er file-i direct use hoy.
        let tmpFile, ownTmp = true;
        try {
          if (localMedia) {
            tmpFile = path.join(MEDIA_DIR, path.basename(localMedia[1]));
            ownTmp = false;
            if (!fs.existsSync(tmpFile)) return sendJson(res, 404, { error: "Media pawa jayni" });
          } else {
            const dl = await outboundFetch(src, { headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" } });
            if (!dl.ok) return sendJson(res, 502, { error: "Source download hoyni (" + dl.status + ")" });
            tmpFile = path.join(os.tmpdir(), "sg-upscale-" + uid() + (isVideo ? ".mp4" : ".img"));
            fs.writeFileSync(tmpFile, Buffer.from(await dl.arrayBuffer()));
          }
        } catch (e) { return sendJson(res, 502, { error: "Source download hoyni: " + e.message }); }
        const vf = `scale=iw*${scale}:ih*${scale}:flags=lanczos,unsharp=5:5:0.6`;
        const args = isVideo
          ? ["-i", tmpFile, "-vf", vf, "-c:v", "libx264", "-preset", "fast", "-crf", "18", "-c:a", "copy", "-movflags", "frag_keyframe+empty_moov", "-f", "mp4", "pipe:1"]
          : ["-i", tmpFile, "-vf", vf, "-f", "image2pipe", "-vcodec", "png", "pipe:1"];
        res.writeHead(200, { "content-type": isVideo ? "video/mp4" : "image/png",
          "content-disposition": `attachment; filename="upscaled-${scale}x.${isVideo ? "mp4" : "png"}"` });
        const ff = spawn("ffmpeg", args);
        ff.stdout.pipe(res); ff.stderr.on("data", () => {});
        const cleanup = () => { if (ownTmp) try { fs.unlinkSync(tmpFile); } catch {} };
        ff.on("error", () => { cleanup(); try { res.end(); } catch {} });
        ff.on("close", cleanup);
        return;
      }
      if (p === "/api/studio/jobs" && req.method === "POST") {
        const b = await readBody(req);
        const prompt = String(b.prompt || "").trim();
        if (!prompt) return sendJson(res, 400, { error: "Prompt dao" });
        const count = Math.max(1, Math.min(4, Math.round(b.count || 1)));
        const mode = b.mode === "video" ? "video" : "image";
        const cs = creditSettings();
        const dur = mode === "video" ? normalizeDuration(b.duration) : 0;
        const cost = count * (mode === "image" ? cs.image_cost : dur <= 5 ? cs.video_5 : dur <= 10 ? cs.video_10 : cs.video_15);
        const holder = studioCredits(auth);
        if (!holder) return sendJson(res, 403, { error: "Account pawa jayni" });
        if (holder.credits < cost) return sendJson(res, 402, { error: "ক্রেডিট শেষ, অ্যাডমিনের সাথে যোগাযোগ করুন", credits: holder.credits, cost });
        holder.credits -= cost; creditTx(auth.username, auth.username, -cost, "generation", mode); saveDb();
        const job = { id: "job-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
          username: auth.username, prompt, mode, count,
          model: normalizeModel(mode, b.model), aspect: b.aspect || "9:16",
          duration: mode === "video" ? dur : null, resolution: normalizeResolution(mode, b.resolution), submode: b.submode || null, cost,
          refs: Array.isArray(b.refs) ? b.refs.filter((r) => typeof r === "string" && r.startsWith("data:image")).slice(0, 5) : [],
          status: "queued", progress: 1, stage: "queued", results: [], createdAt: new Date().toISOString() };
        studioJobs.set(job.id, job); genRecord(job, "pending"); saveDb();
        const position = [...studioJobs.values()].filter((j) => j.status === "queued" || j.status === "running").length;
        runStudioJob(job).catch((e) => { job.status = "failed"; job.stage = "failed"; job.error = e.message; refundJob(job); saveDb(); });
        logEvent("studio-job", `${auth.username}: ${mode} x${count} (${cost} credits)`);
        return sendJson(res, 201, { ...jobView(job), position, credits: holder.credits });
      }
      const jobMatch = p.match(/^\/api\/studio\/jobs\/([^/]+)$/);
      if (jobMatch && req.method === "GET") {
        const job = studioJobs.get(jobMatch[1]);
        if (!job || (auth.role !== "admin" && job.username !== auth.username)) return sendJson(res, 404, { error: "Job pawa jayni" });
        return sendJson(res, 200, jobView(job));
      }

      // open an app in the streamed browser
      const openMatch = p.match(/^\/api\/apps\/([^/]+)\/open$/);
      if (openMatch && req.method === "POST") {
        const app = db.apps.find((a) => a.id === openMatch[1]);
        if (!app) return sendJson(res, 404, { error: "App pawa jayni" });
        const b = await readBody(req);
        const mode = b.mode === "connect" ? "connect" : "user";
        if (mode === "connect" && !isAdmin) return sendJson(res, 403, { error: "Connect mode shudhu admin" });
        if (!isAdmin && app.kind !== "flow") { // Flow Server 1/2/3 sob logged-in user-er
          const u = db.users.find((x) => x.id === auth.userId);
          if (!(u?.appIds || []).includes(app.id)) return sendJson(res, 403, { error: "Ei app e tomar access nai" });
        }
        const session = await openBrowserSession(app, auth, mode);
        return sendJson(res, 201, { sessionId: session.id, appName: app.name, mode, url: session.page.url() });
      }

      const saveMatch = p.match(/^\/api\/sessions\/([^/]+)\/save$/);
      if (saveMatch && req.method === "POST") {
        if (!isAdmin) return sendJson(res, 403, { error: "Shudhu admin session save korte pare" });
        const s = liveSessions.get(saveMatch[1]);
        if (!s || s.mode !== "connect") return sendJson(res, 404, { error: "Connect session pawa jayni" });
        const app = db.apps.find((a) => a.id === s.appId);
        const state = await s.context.storageState();
        app.sessionEnc = encryptJSON(state);
        app.cookieCount = state.cookies.length;
        app.connectedAt = new Date().toISOString();
        saveDb();
        clearProxyJars(app.id);
        logEvent("session-save", `${app.name}: master session saved (${state.cookies.length} cookies)`);
        await closeBrowserSession(s.id);
        return sendJson(res, 200, { ok: true, cookieCount: state.cookies.length });
      }
      const closeMatch = p.match(/^\/api\/sessions\/([^/]+)\/close$/);
      if (closeMatch && req.method === "POST") {
        const s = liveSessions.get(closeMatch[1]);
        if (s && (isAdmin || s.username === auth.username)) await closeBrowserSession(s.id);
        return sendJson(res, 200, { ok: true });
      }

      // ----- admin only below -----
      if (p.startsWith("/api/admin/") && !isAdmin && !isReseller) return sendJson(res, 403, { error: "Admin only" });
      if (p.startsWith("/api/admin/") && isReseller && !/^\/api\/admin\/(users|plans|settings)/.test(p)) return sendJson(res, 403, { error: "Reseller access nai" });
      if (p === "/api/admin/api-keys" && req.method === "POST") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        db.apiKeys = db.apiKeys || [];
        const k = "sg_" + Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
        db.apiKeys.push(k); saveDb();
        return sendJson(res, 201, { apiKey: k });
      }
      if (p === "/api/admin/worker-debug" && req.method === "GET") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        return sendJson(res, 200, db.workerDebug || {});
      }
      if (p === "/api/admin/dashboard" && req.method === "GET") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        const gens = db.generations || [], txs = db.creditTx || [];
        const since = (ms) => gens.filter((g) => g.status === "done" && g.at > Date.now() - ms);
        const cnt = (list, mode) => list.filter((g) => g.mode === mode).length;
        return sendJson(res, 200, {
          users: db.users.filter((u) => (u.role || "user") === "user").length,
          resellers: db.users.filter((u) => u.role === "reseller").length,
          creditsGiven: txs.filter((t) => t.amount > 0 && t.kind !== "refund").reduce((a, t) => a + t.amount, 0),
          creditsUsed: -txs.filter((t) => t.kind === "generation").reduce((a, t) => a + t.amount, 0),
          today: { video: cnt(since(86400e3), "video"), image: cnt(since(86400e3), "image") },
          week: { video: cnt(since(7 * 86400e3), "video"), image: cnt(since(7 * 86400e3), "image") },
          month: { video: cnt(since(30 * 86400e3), "video"), image: cnt(since(30 * 86400e3), "image") },
          recent: gens.slice(0, 30),
        });
      }
      if (p === "/api/admin/plans" && req.method === "GET") return sendJson(res, 200, { plans: db.plans || [] });
      if (p === "/api/admin/plans" && req.method === "POST") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        const b = await readBody(req);
        if (!db.plans) db.plans = [];
        const plan = { id: b.id || uid(), name: String(b.name || "Plan"), credits: Number(b.credits) || 0 };
        const i = db.plans.findIndex((x) => x.id === plan.id);
        if (i >= 0) db.plans[i] = plan; else db.plans.push(plan);
        saveDb(); return sendJson(res, 200, { ok: true, plan });
      }
      if (p === "/api/admin/settings" && req.method === "GET") return sendJson(res, 200, { settings: creditSettings() });
      if (p === "/api/admin/settings" && req.method === "PUT") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        const b = await readBody(req), cs = creditSettings();
        for (const k of ["video_5", "video_10", "video_15", "image_cost"]) if (b[k] !== undefined) cs[k] = Number(b[k]);
        saveDb(); return sendJson(res, 200, { ok: true, settings: cs });
      }
      if (p === "/api/admin/outbound-proxy" && req.method === "GET") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        return sendJson(res, 200, { proxy: publicOutboundProxy() });
      }
      if (p === "/api/admin/outbound-proxy" && req.method === "PUT") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        const b = await readBody(req);
        try {
          const proxy = setOutboundProxy(b.url || "");
          return sendJson(res, 200, { ok: true, proxy });
        } catch (e) { return sendJson(res, 400, { error: e.message }); }
      }
      if (p === "/api/admin/outbound-proxy/test" && req.method === "POST") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        try {
          const r = await outboundFetch("https://api.ipify.org?format=json", { headers: { accept: "application/json" } });
          const j = await r.json().catch(() => ({}));
          return sendJson(res, 200, { ok: true, ip: j.ip || null, proxy: publicOutboundProxy() });
        } catch (e) { return sendJson(res, 502, { error: e.message, proxy: publicOutboundProxy() }); }
      }
      if (p === "/api/admin/flow-diagnostic" && req.method === "GET") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        // ?slot=1|2|3 (default 1) ba ?appId=<id>; ?compare=1 dile
        // no-cookie proxy + saved-session direct chain-o ashe;
        // ?exitIp=0 dile ipify probe skip hoy. Cookie value ashe na.
        const appId = url.searchParams.get("appId");
        const slot = Math.min(3, Math.max(1, Number(url.searchParams.get("slot")) || 1));
        const app = appId
          ? db.apps.find((a) => a.id === appId)
          : ensureFlowServers().find((a) => a.serverSlot === slot);
        if (!app) return sendJson(res, 404, { error: "Flow server/app pawa jayni" });
        if (!isFlowApp(app)) return sendJson(res, 400, { error: "Ei app Google Flow na" });
        try {
          const diag = await flowDiagnostic(app, {
            compare: url.searchParams.get("compare") === "1",
            exitIp: url.searchParams.get("exitIp") !== "0",
          });
          logEvent("flow-diagnostic", `Server ${app.serverSlot || "?"}: ${diag.verdict}`);
          return sendJson(res, 200, diag);
        } catch (e) {
          return sendJson(res, 502, { ok: false, error: e.cause?.message || e.message });
        }
      }
      if (p === "/api/admin/credit-logs" && req.method === "GET") {
        if (!isAdmin) return sendJson(res, 403, { error: "Admin only" });
        return sendJson(res, 200, { logs: (db.creditTx || []).slice(0, 200) });
      }

      if (p === "/api/admin/apps" && req.method === "POST") {
        const b = await readBody(req);
        const v = validateAppUrl(b.url || "");
        if (v.error) return sendJson(res, 400, { error: v.error });
        if (!b.name?.trim()) return sendJson(res, 400, { error: "App er naam dao" });
        const app = {
          id: uid(), name: b.name.trim(), url: v.url, allowedDomains: (b.allowedDomains || "").trim(),
          color: b.color || "#7c5cff", sessionEnc: null, cookieCount: 0, connectedAt: null,
          createdAt: new Date().toISOString(),
        };
        db.apps.push(app); saveDb();
        logEvent("app-add", `App added: ${app.name} (${app.url})`);
        return sendJson(res, 201, { app: publicApp(app) });
      }
      const appMatch = p.match(/^\/api\/admin\/apps\/([^/]+)$/);
      if (appMatch && req.method === "PUT") {
        const app = db.apps.find((a) => a.id === appMatch[1]);
        if (!app) return sendJson(res, 404, { error: "App nai" });
        const b = await readBody(req);
        if (b.name?.trim()) app.name = b.name.trim();
        if (b.url) { const v = validateAppUrl(b.url); if (v.error) return sendJson(res, 400, { error: v.error }); app.url = v.url; }
        if (b.allowedDomains !== undefined) app.allowedDomains = String(b.allowedDomains).trim();
        if (b.color) app.color = b.color;
        if (b.disconnect) { app.sessionEnc = null; app.cookieCount = 0; app.connectedAt = null; clearProxyJars(app.id); }
        saveDb();
        return sendJson(res, 200, { app: publicApp(app) });
      }
      if (appMatch && req.method === "DELETE") {
        db.apps = db.apps.filter((a) => a.id !== appMatch[1]);
        for (const u of db.users) u.appIds = (u.appIds || []).filter((id) => id !== appMatch[1]);
        saveDb();
        return sendJson(res, 200, { ok: true });
      }
      const importMatch = p.match(/^\/api\/admin\/apps\/([^/]+)\/import-cookies$/);
      if (importMatch && req.method === "POST") {
        const app = db.apps.find((a) => a.id === importMatch[1]);
        if (!app) return sendJson(res, 404, { error: "App nai" });
        const b = await readBody(req);
        let state;
        try { state = parseCookieImport(b.text, app); } catch (e) { return sendJson(res, 400, { error: "Cookie parse hoyni: " + e.message }); }
        if (!state.cookies.length) return sendJson(res, 400, { error: "Kono cookie pawa jayni" });
        app.sessionEnc = encryptJSON(state);
        app.cookieCount = state.cookies.length;
        app.connectedAt = new Date().toISOString();
        saveDb();
        clearProxyJars(app.id);
        logEvent("cookie-import", `${app.name}: ${state.cookies.length} cookies imported`);
        return sendJson(res, 200, { ok: true, cookieCount: state.cookies.length });
      }
      const testMatch = p.match(/^\/api\/admin\/apps\/([^/]+)\/test$/);
      if (testMatch && req.method === "POST") {
        const app = db.apps.find((a) => a.id === testMatch[1]);
        if (!app) return sendJson(res, 404, { error: "App nai" });
        if (!app.sessionEnc) return sendJson(res, 400, { error: "Age connect/import koro" });
        const br = await getBrowser();
        const ctx = await makeContext(br, { storageState: decryptJSON(app.sessionEnc), viewport: { width: 1280, height: 800 } });
        try {
          const page = await ctx.newPage();
          await page.goto(app.url, { waitUntil: "domcontentloaded", timeout: 45000 });
          await page.waitForTimeout(1500);
          const finalUrl = page.url();
          const title = await page.title().catch(() => "");
          const looksLoggedOut = /login|signin|sign-in|auth/i.test(finalUrl);
          return sendJson(res, 200, { ok: true, finalUrl, title, looksLoggedOut });
        } finally { await ctx.close().catch(() => {}); }
      }

      const saveProxyMatch = p.match(/^\/api\/admin\/apps\/([^/]+)\/save-proxy$/);
      if (saveProxyMatch && req.method === "POST") {
        const app = db.apps.find((a) => a.id === saveProxyMatch[1]);
        if (!app) return sendJson(res, 404, { error: "App nai" });
        const jar = proxyJars.get(auth.username + "|" + app.id);
        if (!jar || !jar.cookies.size) return sendJson(res, 400, { error: "Proxy diye age login koro, tarpor save" });
        const b = await readBody(req);
        const cookies = [...jar.cookies.values()].map((c) => {
          const out = { name: c.name, value: c.value, domain: c.domain, path: c.path || "/", secure: !!c.secure, httpOnly: !!c.httpOnly };
          if (c.expires && c.expires > 0) out.expires = c.expires;
          if (c.sameSite) out.sameSite = c.sameSite;
          return out;
        });
        const origins = [];
        if (b.origin && Array.isArray(b.localStorage) && b.localStorage.length) {
          try {
            const o = new URL(b.origin);
            // The page origin is the portal origin; map it back to the target origin.
            origins.push({ origin: new URL(app.url).origin, localStorage: b.localStorage });
          } catch { /* ignore */ }
        }
        app.sessionEnc = encryptJSON({ cookies, origins });
        app.cookieCount = cookies.length;
        app.connectedAt = new Date().toISOString();
        saveDb();
        clearProxyJars(app.id);
        logEvent("session-save", `${app.name}: master session saved via proxy login (${cookies.length} cookies)`);
        return sendJson(res, 200, { ok: true, cookieCount: cookies.length });
      }
      if (p === "/api/admin/users" && req.method === "GET") {
        const list = isReseller ? db.users.filter((u) => u.resellerId === auth.userId) : db.users;
        return sendJson(res, 200, {
          users: list.map((u) => ({ id: u.id, username: u.username, role: u.role || "user", credits: u.credits ?? 45000, banned: !!u.banned, planId: u.planId || null, active: u.active, expiresAt: u.expiresAt, appIds: u.appIds || [], createdAt: u.createdAt })),
          myCredits: studioCredits(auth)?.credits ?? 0,
        });
      }
      if (p === "/api/admin/users" && req.method === "POST") {
        const b = await readBody(req);
        const username = String(b.username || "").trim();
        if (!username || !b.password || b.password.length < 6) return sendJson(res, 400, { error: "Username + kompokkhe 6 character password dao" });
        if (username === db.admin?.username || db.users.some((u) => u.username === username)) return sendJson(res, 409, { error: "Ei username already ache" });
        const days = Number(b.days || 0);
        const startCredits = Math.max(0, Number(b.credits) || 0);
        if (isReseller) {
          const me = db.users.find((x) => x.id === auth.userId);
          if (!me || (me.credits ?? 45000) < startCredits) return sendJson(res, 402, { error: "Pool-e porjapto credit nai" });
          me.credits = (me.credits ?? 45000) - startCredits;
          creditTx(auth.username, auth.username, -startCredits, "reseller_grant", username);
        }
        const user = {
          id: uid(), username, hash: hashPassword(b.password), active: true,
          role: isAdmin && b.role === "reseller" ? "reseller" : "user",
          credits: startCredits, banned: false, resellerId: isReseller ? auth.userId : null, planId: b.planId || null,
          appIds: Array.isArray(b.appIds) && b.appIds.length ? b.appIds : ensureFlowServers().map((a) => a.id),
          expiresAt: days > 0 ? new Date(Date.now() + days * 86400000).toISOString() : null,
          createdAt: new Date().toISOString(),
        };
        db.users.push(user);
        if (startCredits) creditTx(username, auth.username, startCredits, "grant", "Initial");
        saveDb();
        logEvent("user-add", `User created: ${username} (${days || "no"} day plan)`);
        return sendJson(res, 201, { ok: true, id: user.id });
      }
      const userMatch = p.match(/^\/api\/admin\/users\/([^/]+)$/);
      if (userMatch && req.method === "PUT") {
        const u = db.users.find((x) => x.id === userMatch[1]);
        if (!u || (isReseller && u.resellerId !== auth.userId)) return sendJson(res, 404, { error: "User nai" });
        const b = await readBody(req);
        if (b.creditsDelta) {
          const d = Number(b.creditsDelta);
          if (isReseller && d > 0) {
            const me = db.users.find((x) => x.id === auth.userId);
            if (!me || (me.credits ?? 45000) < d) return sendJson(res, 402, { error: "Pool-e porjapto credit nai" });
            me.credits = (me.credits ?? 45000) - d;
            creditTx(auth.username, auth.username, -d, "reseller_grant", u.username);
          }
          u.credits = (u.credits ?? 45000) + d;
          creditTx(u.username, auth.username, d, d > 0 ? "grant" : "deduct", b.note || "");
        }
        if (b.banned !== undefined && isAdmin) u.banned = !!b.banned;
        if (b.planId !== undefined) u.planId = b.planId;
        if (b.active !== undefined) u.active = !!b.active;
        if (Array.isArray(b.appIds)) u.appIds = b.appIds;
        if (b.days !== undefined) u.expiresAt = Number(b.days) > 0 ? new Date(Date.now() + Number(b.days) * 86400000).toISOString() : null;
        if (b.password) { if (b.password.length < 6) return sendJson(res, 400, { error: "Password choto" }); u.hash = hashPassword(b.password); }
        saveDb();
        if (!u.active) for (const [id, s] of liveSessions) if (s.username === u.username) await closeBrowserSession(id);
        return sendJson(res, 200, { ok: true });
      }
      if (userMatch && req.method === "DELETE") {
        const u = db.users.find((x) => x.id === userMatch[1]);
        if (isReseller && (!u || u.resellerId !== auth.userId)) return sendJson(res, 404, { error: "User nai" });
        db.users = db.users.filter((x) => x.id !== userMatch[1]);
        saveDb();
        if (u) for (const [id, s] of liveSessions) if (s.username === u.username) await closeBrowserSession(id);
        return sendJson(res, 200, { ok: true });
      }
      if (p === "/api/admin/logs" && req.method === "GET") return sendJson(res, 200, { logs: db.logs.slice(0, 100) });
      const killMatch = p.match(/^\/api\/admin\/live\/([^/]+)$/);
      if (killMatch && req.method === "DELETE") {
        await closeBrowserSession(killMatch[1]);
        return sendJson(res, 200, { ok: true });
      }
      if (p === "/api/admin/live" && req.method === "GET") {
        return sendJson(res, 200, {
          live: [...liveSessions.values()].map((s) => ({ id: s.id, username: s.username, appName: s.appName, mode: s.mode, since: new Date(s.createdAt).toISOString() })),
        });
      }
      return sendJson(res, 404, { error: "Not found" });
    }

    
const STUDIO_UPSCALE_SCRIPT = `<script>
(function(){
  function addBar(img){
    var src = img.currentSrc || img.src || "";
    if(!/^https?:/.test(src) || img.dataset.sgBar) return;
    img.dataset.sgBar = "1";
    var wrap = img.parentElement; if(!wrap) return;
    if(/\.mp4(\?|$)|video/i.test(src)){
      var v=document.createElement("video"); v.src=src; v.controls=true; v.playsInline=true;
      v.className=img.className; img.replaceWith(v);
    }
    var bar=document.createElement("div");
    bar.style.cssText="position:absolute;left:8px;bottom:8px;z-index:30;display:flex;gap:6px";
    [["Download",src],["Upscale 2x","/api/studio/upscale?scale=2&url="+encodeURIComponent(src)],["Upscale 4x","/api/studio/upscale?scale=4&url="+encodeURIComponent(src)]].forEach(function(x){
      var a=document.createElement("a"); a.textContent=x[0]; a.href=x[1]; a.download="";
      a.style.cssText="background:rgba(0,0,0,.8);color:#fff;font-size:11px;padding:5px 9px;border-radius:999px;border:1px solid rgba(255,255,255,.25);text-decoration:none";
      bar.appendChild(a);
    });
    wrap.appendChild(bar);
  }
  function scan(){ document.querySelectorAll("img").forEach(addBar); }
  new MutationObserver(scan).observe(document.body,{childList:true,subtree:true});
  scan();
})();
</script>`;

    // static files
    if ((p === "/studio" || p === "/studio.html") && !auth) {
      res.writeHead(302, { location: "/" }); return res.end();
    }
    const filePath = path.join(ROOT, "public", p === "/" ? "index.html" : p === "/studio" ? "studio.html" : p === "/admin" ? "admin.html" : p);
    if (!filePath.startsWith(path.join(ROOT, "public"))) { res.writeHead(403); return res.end(); }
    fs.readFile(filePath, (err, data) => {
      if (err) { res.writeHead(404); return res.end("not found"); }
      const type = filePath.endsWith(".html") ? "text/html" : filePath.endsWith(".js") ? "text/javascript" : filePath.endsWith(".css") ? "text/css" : "application/octet-stream";
      res.writeHead(200, { "content-type": type + "; charset=utf-8" });
      if (filePath.endsWith("studio.html")) {
        return res.end(data.toString().replace("</body>", STUDIO_UPSCALE_SCRIPT + "</body>"));
      }
      res.end(data);
    });
  } catch (e) {
    console.error(e);
    sendJson(res, 500, { error: e.message || "Server error" });
  }
});
function sessionCookie(token) {
  const secure = process.env.COOKIE_SECURE === "true" ? "; Secure" : "";
  return `portal_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${30 * 24 * 3600}${secure}`;
}

// ---------- WebSocket: screencast + input ----------
const wss = new WebSocketServer({ noServer: true });
wss.on("connection", async (ws, req) => {
  const auth = authFromReq(req);
  const url = new URL(req.url, "http://x");
  const session = liveSessions.get(url.searchParams.get("session") || "");
  if (!auth || !session || (auth.role !== "admin" && session.username !== auth.username)) {
    ws.close(4003, "Forbidden");
    return;
  }
  session.clients.add(ws);
  session.last = Date.now();
  try {
    if (!session.cdp) {
      const cdp = await session.context.newCDPSession(session.page);
      session.cdp = cdp;
      cdp.on("Page.screencastFrame", async ({ data, sessionId }) => {
        broadcast(session, { type: "frame", data, mime: "image/jpeg" });
        try { await cdp.send("Page.screencastFrameAck", { sessionId }); } catch { /* closed */ }
        // Hybrid clarity: motion frames are light JPEG; once the page settles,
        // send one sharp WebP still so text is crystal clear even on slow nets.
        clearTimeout(session.sharpTimer);
        session.sharpTimer = setTimeout(async () => {
          try {
            const shot = await cdp.send("Page.captureScreenshot", { format: "webp", quality: session.sharpQuality || 95 });
            broadcast(session, { type: "frame", data: shot.data, mime: "image/webp" });
          } catch { /* closed */ }
        }, 600);
      });
      session.vw = session.vw || 1280; session.vh = session.vh || 800; session.quality = session.quality || 60;
      await cdp.send("Page.startScreencast", { format: "jpeg", quality: session.quality, everyNthFrame: 1, maxWidth: session.vw, maxHeight: session.vh });
    }
    ws.send(JSON.stringify({ type: "url", url: session.page.url() }));
  } catch (e) {
    ws.send(JSON.stringify({ type: "error", message: e.message }));
  }
  ws.on("message", async (raw) => {
    session.last = Date.now();
    let m;
    try { m = JSON.parse(raw); } catch { return; }
    const page = session.page;
    try {
      if (m.type === "mouse") {
        const x = Math.max(0, Math.min(1, m.x)) * (session.vw || 1280);
        const y = Math.max(0, Math.min(1, m.y)) * (session.vh || 800);
        await page.mouse.move(x, y);
        if (m.event === "down") await page.mouse.down();
        if (m.event === "up") await page.mouse.up();
      } else if (m.type === "wheel") {
        await page.mouse.wheel(m.deltaX || 0, m.deltaY || 0);
      } else if (m.type === "key") {
        await page.keyboard.press(m.key);
      } else if (m.type === "type") {
        await page.keyboard.insertText(String(m.text || "").slice(0, 2000));
      } else if (m.type === "resize") {
        const w = Math.max(800, Math.min(1920, Math.round(m.w || 1280)));
        const h = Math.max(500, Math.min(1200, Math.round(m.h || 800)));
        if (w !== session.vw || h !== session.vh) {
          session.vw = w; session.vh = h;
          await page.setViewportSize({ width: w, height: h }).catch(() => {});
          if (session.cdp) {
            await session.cdp.send("Page.stopScreencast").catch(() => {});
            await session.cdp.send("Page.startScreencast", { format: "jpeg", quality: session.quality || 82, everyNthFrame: 1, maxWidth: w, maxHeight: h }).catch(() => {});
          }
        }
      } else if (m.type === "quality") {
        const modes = { auto: [60, 92], clear: [92, 98], smooth: [45, 85] };
        const [q, sq] = modes[m.mode] || modes.auto;
        session.quality = q; session.sharpQuality = sq;
        if (session.cdp) {
          await session.cdp.send("Page.stopScreencast").catch(() => {});
          await session.cdp.send("Page.startScreencast", { format: "jpeg", quality: q, everyNthFrame: 1, maxWidth: session.vw || 1280, maxHeight: session.vh || 800 }).catch(() => {});
        }
      } else if (m.type === "navigate") {
        if (m.action === "back") await page.goBack().catch(() => {});
        if (m.action === "forward") await page.goForward().catch(() => {});
        if (m.action === "reload") await page.reload().catch(() => {});
        if (m.action === "home") {
          const app = db.apps.find((a) => a.id === session.appId);
          if (app) await page.goto(app.url).catch(() => {});
        }
        broadcast(session, { type: "url", url: page.url() });
      } else if (m.type === "close") {
        await closeBrowserSession(session.id);
      }
    } catch { /* page may have navigated/closed */ }
  });
  ws.on("close", () => session.clients.delete(ws));
});

// Upgrade dispatch: /ws = screencast, /proxy/... = proxied target WebSocket.
server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/ws") {
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
    return;
  }
  const m = url.pathname.match(/^\/proxy\/([^/]+)(\/.*)?$/);
  if (!m) { socket.destroy(); return; }
  const auth = authFromReq(req);
  const app = db.apps.find((a) => a.id === m[1]);
  if (!auth || !app || !app.sessionEnc) { socket.destroy(); return; }
  if (auth.role !== "admin" && app.kind !== "flow") {
    const u = db.users.find((x) => x.id === auth.userId);
    if (!(u?.appIds || []).includes(app.id)) { socket.destroy(); return; }
  }
  let rest = m[2] || "/";
  let targetHost = new URL(app.url).hostname;
  const hostMatch = rest.match(/^\/@([^/]+)(\/.*)?$/);
  if (hostMatch) { targetHost = hostMatch[1]; rest = hostMatch[2] || "/"; }
  if (!hostAllowed(app, targetHost)) { socket.destroy(); return; }
  const appUrl = new URL(app.url);
  const targetOrigin = `${appUrl.protocol}//${targetHost === appUrl.hostname ? appUrl.host : targetHost}`;
  const target = new URL(rest + url.search, targetOrigin);
  target.protocol = target.protocol === "https:" ? "wss:" : "ws:";
  const jar = proxyJar(app, auth.username);
  const { WebSocket: WsClient } = require("ws");
  const protocols = (req.headers["sec-websocket-protocol"] || "").split(",").map((s) => s.trim()).filter(Boolean);
  const wsCookie = jarCookieHeader(jar, new URL(rest, targetOrigin));
  const wsAgent = outboundWsAgent(target);
  const wsOrigin = isFlowApp(app) ? "https://flow.google.com" : appUrl.origin;
  const wsAuth = isFlowApp(app) &&
    /(^|\.)(googleapis\.com|labs\.google|google\.com)$/.test(targetHost)
    ? sapisidAuthHeader(jar, wsOrigin) : null;
  const upstream = new WsClient(target.toString(), protocols.length ? protocols : undefined, {
    ...(wsAgent ? { agent: wsAgent } : {}),
    headers: {
      ...(wsCookie ? { cookie: wsCookie } : {}),
      ...(wsAuth ? { authorization: wsAuth, "x-goog-authuser": "0" } : {}),
      origin: wsOrigin,
      "user-agent": req.headers["user-agent"] || "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "accept-language": req.headers["accept-language"] || "en-US,en;q=0.9",
    },
  });
  const proxyWss = new WebSocketServer({ noServer: true });
  proxyWss.handleUpgrade(req, socket, head, (client) => {
    const queue = [];
    client.on("message", (data, isBinary) => {
      if (upstream.readyState === 1) upstream.send(data, { binary: isBinary });
      else queue.push([data, isBinary]);
    });
    upstream.on("open", () => { for (const [d, b] of queue) upstream.send(d, { binary: b }); });
    upstream.on("message", (data, isBinary) => { if (client.readyState === 1) client.send(data, { binary: isBinary }); });
    upstream.on("close", () => { try { client.close(); } catch { /* ignore */ } });
    upstream.on("error", () => { try { client.close(); } catch { /* ignore */ } });
    client.on("close", () => { try { upstream.close(); } catch { /* ignore */ } });
  });
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log(`SessionGate running on http://localhost:${PORT}`);
    if (!db.admin) console.log("First run: open the site and create the admin account.");
  });
}
module.exports = { jarCookieHeader, jarStoreSetCookie, sapisidAuthHeader, mergeSapisidAuth, hostAllowed, FLOW_DOMAINS,
  parseOutboundProxy, maskOutboundProxy, publicOutboundProxy, outboundFetch,
  flowDiagnostic, diagChain, diagCookieSummary, sanitizeDiagUrl };
