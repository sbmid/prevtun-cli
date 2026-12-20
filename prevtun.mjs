#!/usr/bin/env node
/**
 * Prevtun CLI Client
 *
 * Cara kerja:
 * - `npx prevtun login`: Membuka browser untuk otorisasi 1x, lalu menyimpan API Key akun di `~/.prevtun/config.json`.
 * - `npx prevtun [port]`: Memilih tunnel aktif dari akun (otomatis jika 1 / ingat folder project) & meneruskan trafik HTTP + WebSocket ke localhost.
 * - Tetap mendukung mode langsung `--token pvt_...` dan auto-reconnect saat koneksi terputus atau server lokal restart.
 *
 * Requirements: Node.js >= 22 (built-in global WebSocket, fetch, parseArgs, node:readline/promises).
 * Dependencies: Zero external dependencies.
 *
 * Author: Azrial Galih Prasetyo
 * Instagram: @al.sebirumatahari_
 * Telegram: @sbmshop
 */

import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { parseArgs } from "node:util";
import readline from "node:readline/promises";

const CONFIG_DIR = path.join(os.homedir(), ".prevtun");
const CONFIG_FILE = path.join(CONFIG_DIR, "config.json");

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "content-encoding",
]);

function printUsage() {
  console.log(`
Prevtun CLI — Expose localhost demos to *.demopages.*

Usage:
  npx prevtun login [--server https://prevtun.com]
  npx prevtun up [--server https://prevtun.com] [--host 127.0.0.1]
  npx prevtun service install [--server https://prevtun.com]
  npx prevtun service uninstall
  npx prevtun [port] [--name <subdomain>] [--server https://prevtun.com]
  npx prevtun <port> --token <pvt_token> [--server https://prevtun.com]
  npx prevtun logout

Options:
  --name, -n     Select a specific subdomain/slug (when using >1 tunnel)
  --token, -t    Direct tunnel token (or set PREVTUN_TOKEN env var)
  --server, -s   Control plane URL (default: https://prevtun.com)
  --host, -H     Target local host (default: 127.0.0.1)
  --help, -h     Show this help message
`);
}

function logError(fn, data, err) {
  const message =
    err instanceof Error
      ? err.message
      : typeof err?.message === "string" && err.message
        ? err.message
        : err?.error instanceof Error
          ? err.error.message
          : String(err);
  console.error(
    JSON.stringify({
      file: "cli/prevtun.mjs",
      fn,
      data,
      error: message,
    }),
  );
}

function deriveLocalKey() {
  const identity = `${os.hostname()}:${os.homedir()}:${os.userInfo().username}`;
  return crypto.scryptSync(identity, "prevtun-cli-v1", 32);
}

function encryptSecret(plain) {
  if (!plain || typeof plain !== "string") return plain;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", deriveLocalKey(), iv);
  const encrypted = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return {
    enc: "aes-256-gcm",
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: encrypted.toString("base64"),
  };
}

function decryptSecret(val) {
  if (!val) return "";
  if (typeof val === "string") return val;
  if (val.enc === "aes-256-gcm") {
    const decipher = crypto.createDecipheriv("aes-256-gcm", deriveLocalKey(), Buffer.from(val.iv, "base64"));
    decipher.setAuthTag(Buffer.from(val.tag, "base64"));
    return Buffer.concat([decipher.update(Buffer.from(val.data, "base64")), decipher.final()]).toString("utf8");
  }
  return "";
}

function readConfig() {
  try {
    const cfg = JSON.parse(fs.readFileSync(CONFIG_FILE, "utf8"));
    if (cfg?.servers) {
      for (const entry of Object.values(cfg.servers)) {
        if (entry?.apiKey) entry.apiKey = decryptSecret(entry.apiKey);
      }
    }
    return cfg;
  } catch {
    return {};
  }
}

function writeConfig(cfg) {
  fs.mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  const cloned = structuredClone(cfg);
  if (cloned?.servers) {
    for (const entry of Object.values(cloned.servers)) {
      if (typeof entry?.apiKey === "string" && entry.apiKey) {
        entry.apiKey = encryptSecret(entry.apiKey);
      }
    }
  }
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(cloned, null, 2), { mode: 0o600 });
}

function escapeHtml(raw) {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function openBrowser(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return;
  const safeUrl = parsed.toString();

  if (process.platform === "win32") {
    // PowerShell Start-Process prevents cmd.exe from splitting query strings on `&`
    const psUrl = safeUrl.replace(/'/g, "''");
    spawn("powershell", ["-NoProfile", "-Command", `Start-Process '${psUrl}'`], {
      detached: true,
      stdio: "ignore",
    }).unref();
  } else if (process.platform === "darwin") {
    spawn("open", [safeUrl], { detached: true, stdio: "ignore" }).unref();
  } else {
    spawn("xdg-open", [safeUrl], { detached: true, stdio: "ignore" }).unref();
  }
}

async function runBrowserLogin(serverBase) {
  const stateToken = crypto.randomBytes(16).toString("hex");

  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
      if (reqUrl.pathname !== "/callback") {
        res.writeHead(404);
        res.end("Not found");
        return;
      }

      const key = (reqUrl.searchParams.get("key") || "").trim();
      const returnedState = (reqUrl.searchParams.get("state") || "").trim();
      const email = (reqUrl.searchParams.get("email") || "").trim();

      if (!key || returnedState !== stateToken) {
        res.writeHead(400, { "content-type": "text/html; charset=utf-8", connection: "close" });
        res.end("<h1>Authorization failed</h1><p>Invalid state or key. Please re-run <code>npx prevtun login</code>.</p>");
        return;
      }

      const cfg = readConfig();
      cfg.servers = cfg.servers || {};
      cfg.servers[serverBase] = {
        apiKey: key,
        email,
        projects: cfg.servers[serverBase]?.projects || {},
      };
      writeConfig(cfg);

      res.writeHead(200, { "content-type": "text/html; charset=utf-8", connection: "close" });
      res.end(
        `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Prevtun CLI Authorized</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:#fcfcfc;color:#171717}.card{max-width:420px;padding:28px;background:#fff;border:1px solid #e5e5e5;border-radius:10px}h1{margin:0 0 8px;font-size:18px}p{margin:0;font-size:14px;color:#525252}</style></head><body><div class="card"><h1>Prevtun CLI Login Successful</h1><p>Authenticated as <strong>${escapeHtml(email)}</strong>. You can close this tab and return to your terminal.</p></div></body></html>`,
        () => {
          server.close();
          server.closeAllConnections?.();
          console.log(`[Prevtun] Logged in as ${email}. Config saved to ${CONFIG_FILE}`);
          resolve();
        },
      );
    });

    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      const authUrl = `${serverBase}/?cli_port=${port}&cli_state=${stateToken}`;
      const useColor = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
      const c = (code, text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);
      console.log("");
      console.log(`${c("1;32", "● Prevtun CLI Login")}`);
      console.log(`${c("2", "Authenticate your device at:")}`);
      console.log(`${c("4;36", authUrl)}`);
      console.log("");
      console.log(`Press ${c("1", "ENTER")} to open in the browser... ${c("2", "(waiting for callback)")}`);

      if (process.stdin.isTTY) {
        process.stdin.resume();
        process.stdin.once("data", () => {
          openBrowser(authUrl);
        });
      } else {
        openBrowser(authUrl);
      }
    });

    server.on("error", reject);
  });
}

async function createQuickTunnel(serverBase, port) {
  const res = await fetch(`${serverBase}/api/quick-tunnels`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ localPortHint: port }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    console.error(`[Prevtun] ${data.error || `Failed to create quick tunnel (${res.status})`}`);
    process.exit(1);
  }
  return data;
}

async function resolveTunnelFromAccount(serverBase, nameFlag, explicitPort) {
  const cfg = readConfig();
  const entry = cfg.servers?.[serverBase];
  if (!entry?.apiKey) {
    if (explicitPort && !nameFlag) {
      const qt = await createQuickTunnel(serverBase, explicitPort);
      const useColor = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
      const c = (code, text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);
      console.log("");
      console.log(`${c("1;32", "● Prevtun Quick Tunnel")} ${c("2", "(no login required · no time limit)")}`);
      console.log(`  Public URL : ${c("4;36", qt.url)}`);
      console.log(`  Forwarding : http://127.0.0.1:${explicitPort}`);
      console.log(`  ${c("2", "Need custom subdomains or no expiry? Run: npx prevtun login")}`);
      console.log("");
      return { apiKey: qt.token, fqdn: qt.fqdn, port: explicitPort };
    }
    console.error(`[Prevtun] Not logged in to ${serverBase}. Run:\n  npx prevtun login${serverBase !== "https://prevtun.com" ? ` --server ${serverBase}` : ""}`);
    process.exit(1);
  }

  const res = await fetch(`${serverBase}/api/cli/tunnels`, {
    headers: { Authorization: `Bearer ${entry.apiKey}` },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    console.error(`[Prevtun] ${data.error || `Failed to fetch tunnels (${res.status})`}`);
    process.exit(1);
  }

  const tunnels = data.tunnels || [];
  if (tunnels.length === 0) {
    console.error(`[Prevtun] No active tunnels found for ${data.email}. Create one at ${serverBase}`);
    process.exit(1);
  }

  let chosen = null;
  if (nameFlag) {
    const target = nameFlag.trim().toLowerCase();
    chosen = tunnels.find((t) => t.fqdn.toLowerCase() === target || t.slug.toLowerCase() === target);
    if (!chosen) {
      console.error(`[Prevtun] Tunnel "${nameFlag}" not found or expired.`);
      process.exit(1);
    }
  } else {
    const rememberedFqdn = entry.projects?.[process.cwd()];
    if (rememberedFqdn) {
      chosen = tunnels.find((t) => t.fqdn === rememberedFqdn) || null;
    }
    if (!chosen && tunnels.length === 1) {
      chosen = tunnels[0];
    }
    if (!chosen) {
      console.log(`\nAccount: ${data.email} — Select a tunnel for this directory:`);
      tunnels.forEach((t, i) => {
        console.log(`  [${i + 1}] https://${t.fqdn} (port :${t.localPortHint})`);
      });
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      const answer = (await rl.question("\nEnter number [1]: ")).trim();
      rl.close();
      const idx = answer ? Number.parseInt(answer, 10) - 1 : 0;
      if (!Number.isInteger(idx) || idx < 0 || idx >= tunnels.length) {
        console.error("Invalid selection.");
        process.exit(1);
      }
      chosen = tunnels[idx];
    }
  }

  // Remember selected subdomain for this project directory
  entry.projects = entry.projects || {};
  entry.projects[process.cwd()] = chosen.fqdn;
  cfg.servers[serverBase] = entry;
  writeConfig(cfg);

  const port = explicitPort ?? chosen.localPortHint ?? 3000;
  return { apiKey: entry.apiKey, fqdn: chosen.fqdn, port };
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    name: { type: "string", short: "n" },
    token: { type: "string", short: "t" },
    server: { type: "string", short: "s", default: "https://prevtun.com" },
    host: { type: "string", short: "H", default: "127.0.0.1" },
    help: { type: "boolean", short: "h", default: false },
  },
});

if (values.help) {
  printUsage();
  process.exit(0);
}

const serverBase = (values.server || "https://prevtun.com").replace(/\/+$/, "");
const localHost = values.host || "127.0.0.1";
const subcommand = positionals[0];

if (subcommand === "login") {
  await runBrowserLogin(serverBase);
  process.exit(0);
}

if (subcommand === "logout") {
  const cfg = readConfig();
  if (cfg.servers?.[serverBase]) {
    delete cfg.servers[serverBase];
    writeConfig(cfg);
  }
  console.log(`[Prevtun] Logged out from ${serverBase}`);
  process.exit(0);
}

function buildWsUrl(serverBase, token, fqdn) {
  const parsed = new URL(serverBase);
  const wsProto = parsed.protocol === "http:" ? "ws:" : "wss:";
  const isProdPrevtun = parsed.hostname === "prevtun.com" || parsed.hostname === "dash.prevtun.com";
  const wsHost = isProdPrevtun ? "relay.prevtun.com" : parsed.host;
  const u = new URL(`${wsProto}//${wsHost}/ws/tunnel`);
  u.searchParams.set("token", token);
  if (fqdn) u.searchParams.set("fqdn", fqdn);
  return u.toString();
}

function renderLocalRestartingHtml(targetOrigin) {
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="3"><title>Local server restarting</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:#fcfcfc;color:#171717}.box{max-width:440px;padding:24px;background:#fff;border:1px solid #e5e5e5;border-radius:10px}h1{margin:0 0 8px;font-size:18px}p{margin:0;font-size:14px;color:#525252}</style></head><body><div class="box"><h1>Local server restarting</h1><p>Prevtun tunnel is still connected, but <code>${targetOrigin}</code> is not responding yet. Retrying automatically in 3 seconds.</p></div></body></html>`;
  return Buffer.from(html, "utf8").toString("base64");
}

function createTunnelSession({ serverBase, wsUrl, fqdn, localHost, initialPort }) {
  let port = initialPort;
  let localOrigin = `http://${localHost}:${port}`;
  let localWsOrigin = `ws://${localHost}:${port}`;
  const visitorStreams = new Map();
  let attempt = 0;
  let stopping = false;
  let activeWs = null;
  let reconnectTimer = null;

  function closeAllVisitorStreams() {
    for (const [, entry] of visitorStreams.entries()) {
      try {
        entry.ws.close(1000, "Tunnel closed");
      } catch {
        // Ignore
      }
    }
    visitorStreams.clear();
  }

  async function handleIncomingRequest(tunnelWs, msg) {
    const startedAt = Date.now();
    const targetUrl = `${localOrigin}${msg.path || "/"}`;

    const reqHeaders = new Headers();
    for (const [k, v] of msg.headers || []) {
      const lower = k.toLowerCase();
      if (!HOP_BY_HOP.has(lower) && lower !== "host") {
        reqHeaders.append(k, v);
      }
    }
    reqHeaders.set("host", `${localHost}:${port}`);

    const hasBody = msg.method !== "GET" && msg.method !== "HEAD" && msg.bodyBase64;
    const body = hasBody ? Buffer.from(msg.bodyBase64, "base64") : undefined;

    try {
      const res = await fetch(targetUrl, {
        method: msg.method,
        headers: reqHeaders,
        body,
        redirect: "manual",
      });

      const buf = Buffer.from(await res.arrayBuffer());
      const resHeaders = [];
      res.headers.forEach((value, key) => {
        if (!HOP_BY_HOP.has(key.toLowerCase())) {
          resHeaders.push([key, value]);
        }
      });

      if (tunnelWs.readyState === WebSocket.OPEN) {
        tunnelWs.send(
          JSON.stringify({
            type: "http_response",
            id: msg.id,
            status: res.status,
            headers: resHeaders,
            bodyBase64: buf.toString("base64"),
          }),
        );
      }
      const elapsed = Date.now() - startedAt;
      const prefix = fqdn ? `[${fqdn}] ` : "";
      console.log(`[${new Date().toLocaleTimeString()}] ${prefix}${res.status} ${msg.method} ${msg.path} (${elapsed}ms)`);
    } catch (err) {
      logError("handleIncomingRequest", { fqdn, targetUrl, method: msg.method, path: msg.path }, err);
      if (tunnelWs.readyState === WebSocket.OPEN) {
        tunnelWs.send(
          JSON.stringify({
            type: "http_response",
            id: msg.id,
            status: 502,
            headers: [
              ["content-type", "text/html; charset=utf-8"],
              ["cache-control", "no-store"],
            ],
            bodyBase64: renderLocalRestartingHtml(localOrigin),
          }),
        );
      }
    }
  }

  function handleVisitorWsOpen(tunnelWs, msg) {
    const targetUrl = `${localWsOrigin}${msg.path || "/"}`;
    const protocols = msg.protocols
      ? msg.protocols
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean)
      : undefined;

    let localWs;
    try {
      localWs = protocols?.length ? new WebSocket(targetUrl, protocols) : new WebSocket(targetUrl);
      localWs.binaryType = "arraybuffer";
    } catch (err) {
      logError("handleVisitorWsOpen", { fqdn, targetUrl }, err);
      if (tunnelWs.readyState === WebSocket.OPEN) {
        tunnelWs.send(JSON.stringify({ type: "ws_close", id: msg.id, code: 1011, reason: "Local WS failed" }));
      }
      return;
    }

    const entry = { ws: localWs, queue: [] };
    visitorStreams.set(msg.id, entry);

    localWs.addEventListener("open", () => {
      for (const queued of entry.queue) {
        if (localWs.readyState === WebSocket.OPEN) localWs.send(queued);
      }
      entry.queue = [];
    });

    localWs.addEventListener("message", async (event) => {
      if (tunnelWs.readyState !== WebSocket.OPEN) return;
      if (typeof event.data === "string") {
        tunnelWs.send(JSON.stringify({ type: "ws_data", id: msg.id, isBinary: false, data: event.data }));
        return;
      }
      const buf =
        event.data instanceof ArrayBuffer
          ? Buffer.from(event.data)
          : Buffer.from(await event.data.arrayBuffer());
      tunnelWs.send(
        JSON.stringify({ type: "ws_data", id: msg.id, isBinary: true, data: buf.toString("base64") }),
      );
    });

    localWs.addEventListener("close", (event) => {
      visitorStreams.delete(msg.id);
      if (tunnelWs.readyState === WebSocket.OPEN) {
        tunnelWs.send(
          JSON.stringify({
            type: "ws_close",
            id: msg.id,
            code: event.code,
            reason: event.reason || "",
          }),
        );
      }
    });

    localWs.addEventListener("error", (err) => {
      logError("localWs.error", { fqdn, targetUrl, streamId: msg.id }, err);
    });
  }

  function handleVisitorWsData(msg) {
    const entry = visitorStreams.get(msg.id);
    if (!entry) return;
    const payload = msg.isBinary ? Buffer.from(msg.data, "base64") : msg.data;
    if (entry.ws.readyState === WebSocket.CONNECTING) {
      entry.queue.push(payload);
    } else if (entry.ws.readyState === WebSocket.OPEN) {
      entry.ws.send(payload);
    }
  }

  function handleVisitorWsClose(msg) {
    const entry = visitorStreams.get(msg.id);
    if (!entry) return;
    visitorStreams.delete(msg.id);
    try {
      entry.ws.close(msg.code === 1000 || (msg.code >= 3000 && msg.code <= 4999) ? msg.code : 1000, msg.reason || "");
    } catch {
      // Ignore
    }
  }

  function connect() {
    if (stopping) return;
    const ws = new WebSocket(wsUrl);
    activeWs = ws;
    let heartbeatTimer = null;

    ws.addEventListener("open", () => {
      attempt = 0;
      const publicInfo = fqdn ? `https://${fqdn} -> ` : "";
      console.log(`[Prevtun] Connected -> ${publicInfo}${localOrigin} (HTTP & WS)`);
      heartbeatTimer = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send("ping");
        }
      }, 25_000);
    });

    ws.addEventListener("message", (event) => {
      if (typeof event.data !== "string" || event.data === "pong") return;
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch (err) {
        logError("ws.message", { fqdn, preview: String(event.data).slice(0, 80) }, err);
        return;
      }
      if (msg.type === "http_request") {
        void handleIncomingRequest(ws, msg);
      } else if (msg.type === "ws_open") {
        handleVisitorWsOpen(ws, msg);
      } else if (msg.type === "ws_data") {
        handleVisitorWsData(msg);
      } else if (msg.type === "ws_close") {
        handleVisitorWsClose(msg);
      }
    });

    ws.addEventListener("close", (event) => {
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      closeAllVisitorStreams();
      if (stopping) return;

      if (event.code === 4001) {
        console.log(`[Prevtun] ${fqdn || "Tunnel"} replaced by a newer CLI session.`);
        stopping = true;
        return;
      }

      const delayMs = Math.min(1000 * 2 ** attempt, 15_000);
      attempt += 1;
      console.log(`[Prevtun] ${fqdn || "Tunnel"} disconnected (code ${event.code}). Reconnecting in ${delayMs / 1000}s...`);
      reconnectTimer = setTimeout(connect, delayMs);
    });

    ws.addEventListener("error", (err) => {
      logError("ws.error", { fqdn, serverBase, port }, err);
    });
  }

  connect();

  return {
    getPort: () => port,
    setPort(nextPort) {
      if (nextPort === port) return;
      port = nextPort;
      localOrigin = `http://${localHost}:${port}`;
      localWsOrigin = `ws://${localHost}:${port}`;
      console.log(`[Prevtun] Route updated: https://${fqdn} -> ${localOrigin}`);
    },
    stop() {
      stopping = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      closeAllVisitorStreams();
      try {
        activeWs?.close(1000, "Route removed");
      } catch {
        // Ignore
      }
    },
  };
}

async function runMultiRouteConnector(serverBase, localHost) {
  const cfg = readConfig();
  const apiKey = cfg.servers?.[serverBase]?.apiKey;
  if (!apiKey) {
    console.error(`[Prevtun] Not logged in to ${serverBase}. Run:\n  npx prevtun login${serverBase !== "https://prevtun.com" ? ` --server ${serverBase}` : ""}`);
    process.exit(1);
  }

  const sessions = new Map();
  console.log(`[Prevtun] Connector started for ${serverBase} (auto-sync every 10s)...`);

  async function syncRoutes() {
    try {
      const res = await fetch(`${serverBase}/api/cli/tunnels`, {
        headers: { Authorization: `Bearer ${apiKey}` },
      });
      const data = await res.json();
      if (!res.ok) {
        logError("syncRoutes", { serverBase, status: res.status }, data?.error || "Failed to fetch routes");
        return;
      }

      const activeFqdns = new Set();
      for (const t of data.tunnels || []) {
        activeFqdns.add(t.fqdn);
        const targetPort = t.localPortHint || 3000;
        const existing = sessions.get(t.fqdn);
        if (existing) {
          existing.setPort(targetPort);
        } else {
          const wsUrl = buildWsUrl(serverBase, apiKey, t.fqdn);
          sessions.set(
            t.fqdn,
            createTunnelSession({ serverBase, wsUrl, fqdn: t.fqdn, localHost, initialPort: targetPort }),
          );
        }
      }

      for (const [fqdn, session] of sessions.entries()) {
        if (!activeFqdns.has(fqdn)) {
          console.log(`[Prevtun] Route removed: ${fqdn}`);
          session.stop();
          sessions.delete(fqdn);
        }
      }

      if (sessions.size === 0) {
        console.log(`[Prevtun] Waiting for routes... Add a route at ${serverBase}`);
      }
    } catch (err) {
      logError("syncRoutes", { serverBase }, err);
    }
  }

  await syncRoutes();
  const timer = setInterval(syncRoutes, 10_000);

  process.on("SIGINT", () => {
    clearInterval(timer);
    for (const session of sessions.values()) session.stop();
    console.log("\n[Prevtun] Connector stopped.");
    process.exit(0);
  });
}

async function handleServiceCommand(action, serverBase, localHost) {
  const platform = process.platform;
  const nodeBin = process.execPath;
  const scriptPath = fs.realpathSync(process.argv[1]);
  const runnerDir = path.join(CONFIG_DIR, "connector");
  fs.mkdirSync(runnerDir, { recursive: true });
  const localScript = path.join(runnerDir, "prevtun.mjs");
  fs.copyFileSync(scriptPath, localScript);

  if (action === "install") {
    const cfg = readConfig();
    if (!cfg.servers?.[serverBase]?.apiKey) {
      console.log("[Prevtun] Account not authorized yet. Starting browser login...");
      await runBrowserLogin(serverBase);
    }

    if (platform === "linux") {
      const unitDir = path.join(os.homedir(), ".config", "systemd", "user");
      const unitFile = path.join(unitDir, "prevtun.service");
      fs.mkdirSync(unitDir, { recursive: true });
      fs.writeFileSync(
        unitFile,
        `[Unit]\nDescription=Prevtun Multi-Route Connector\nAfter=network-online.target\n\n[Service]\nExecStart="${nodeBin}" "${localScript}" up --server "${serverBase}" --host "${localHost}"\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n`,
      );
      spawnSync("systemctl", ["--user", "daemon-reload"], { stdio: "inherit" });
      spawnSync("systemctl", ["--user", "enable", "--now", "prevtun.service"], { stdio: "inherit" });
      console.log(`[Prevtun] Background service installed & started (${unitFile}).`);
      return;
    }

    if (platform === "darwin") {
      const plistDir = path.join(os.homedir(), "Library", "LaunchAgents");
      const plistFile = path.join(plistDir, "com.prevtun.connector.plist");
      fs.mkdirSync(plistDir, { recursive: true });
      fs.writeFileSync(
        plistFile,
        `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n<key>Label</key><string>com.prevtun.connector</string>\n<key>ProgramArguments</key><array><string>${nodeBin}</string><string>${localScript}</string><string>up</string><string>--server</string><string>${serverBase}</string><string>--host</string><string>${localHost}</string></array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n</dict></plist>\n`,
      );
      spawnSync("launchctl", ["unload", plistFile], { stdio: "ignore" });
      spawnSync("launchctl", ["load", "-w", plistFile], { stdio: "inherit" });
      console.log(`[Prevtun] Background LaunchAgent installed & started (${plistFile}).`);
      return;
    }

    if (platform === "win32") {
      const startupDir = path.join(os.homedir(), "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
      fs.mkdirSync(startupDir, { recursive: true });
      const vbsFile = path.join(startupDir, "prevtun-connector.vbs");
      const cmd = `""${nodeBin}"" ""${localScript}"" up --server ""${serverBase}"" --host ""${localHost}""`;
      fs.writeFileSync(vbsFile, `CreateObject("WScript.Shell").Run "${cmd}", 0, False\r\n`);
      const child = spawn(nodeBin, [localScript, "up", "--server", serverBase, "--host", localHost], {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
      });
      child.unref();
      console.log(`[Prevtun] Background connector installed (Startup) & running silently (PID ${child.pid}).`);
      return;
    }

    console.error(`[Prevtun] Unsupported OS for service install: ${platform}. Run 'npx prevtun up' instead.`);
    process.exit(1);
  }

  if (action === "uninstall") {
    if (platform === "linux") {
      const unitFile = path.join(os.homedir(), ".config", "systemd", "user", "prevtun.service");
      spawnSync("systemctl", ["--user", "disable", "--now", "prevtun.service"], { stdio: "ignore" });
      if (fs.existsSync(unitFile)) fs.unlinkSync(unitFile);
      spawnSync("systemctl", ["--user", "daemon-reload"], { stdio: "ignore" });
    } else if (platform === "darwin") {
      const plistFile = path.join(os.homedir(), "Library", "LaunchAgents", "com.prevtun.connector.plist");
      spawnSync("launchctl", ["unload", plistFile], { stdio: "ignore" });
      if (fs.existsSync(plistFile)) fs.unlinkSync(plistFile);
    } else if (platform === "win32") {
      const vbsFile = path.join(os.homedir(), "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "prevtun-connector.vbs");
      if (fs.existsSync(vbsFile)) fs.unlinkSync(vbsFile);
    }
    console.log("[Prevtun] Background connector service uninstalled.");
    return;
  }

  console.error("Usage: npx prevtun service <install|uninstall>");
  process.exit(1);
}

if (subcommand === "service") {
  const action = positionals[1] || "install";
  await handleServiceCommand(action, serverBase, localHost);
  process.exit(0);
}

if (subcommand === "up" || (subcommand === undefined && !values.token && !values.name)) {
  await runMultiRouteConnector(serverBase, localHost);
} else {
  let explicitPort = null;
  if (subcommand !== undefined) {
    explicitPort = Number(subcommand);
    if (!Number.isInteger(explicitPort) || explicitPort < 1 || explicitPort > 65535) {
      console.error("Error: Invalid local port (example: npx prevtun up, npx prevtun 3000, or npx prevtun login)");
      process.exit(1);
    }
  }

  let authToken = (values.token || process.env.PREVTUN_TOKEN || "").trim();
  let targetFqdn = null;
  let port = explicitPort ?? 3000;

  if (!authToken) {
    const resolved = await resolveTunnelFromAccount(serverBase, values.name, explicitPort);
    authToken = resolved.apiKey;
    targetFqdn = resolved.fqdn;
    port = resolved.port;
  }

  let wsUrl;
  try {
    wsUrl = buildWsUrl(serverBase, authToken, targetFqdn);
  } catch (err) {
    logError("parseServerUrl", { serverBase }, err);
    process.exit(1);
  }

  console.log(`[Prevtun] Connecting to ${serverBase} -> http://${localHost}:${port} ...`);
  const session = createTunnelSession({ serverBase, wsUrl, fqdn: targetFqdn, localHost, initialPort: port });

  process.on("SIGINT", () => {
    session.stop();
    console.log("\n[Prevtun] Tunnel stopped.");
    process.exit(0);
  });
}
