// Local Relay: a loopback listener that forwards authenticated HTTP and WebSocket traffic to this server
// with the server's own loopback headers, the same way Cloudroom Connect relays cloudroom.run traffic.
// Other computers reach the listener only through SSH port forwards. Every request must present either a
// per-machine key (issued through the server-access provider) or a window cookie (issued by pairing with a
// one-time code from `room-cli local-relay pair`); without that check any local process could borrow the
// server's trust through the listener.
import { spawn } from "node:child_process";
import { createHash, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import net from "node:net";
import type { Duplex } from "node:stream";
import type { RoomPluginApi } from "@cloudroom/plugin-sdk";

const MACHINE_HEADER = "x-room-local-relay-machine";
const COOKIE = "room_local_relay";
const PAIR_PATH = "/__local-relay/pair";
const PAIR_TTL_MS = 10 * 60_000;
const PAIR_ATTEMPTS = 5;
const CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
// Chromium caps cookie lifetimes at 400 days.
const COOKIE_MAX_AGE_S = 400 * 24 * 60 * 60;
// The relay decides who the caller is; callers may not set these themselves.
const CALLER_SET_HEADERS = new Set([
  "host",
  MACHINE_HEADER,
  "x-room-gate-auth",
  "x-bb-gate-auth",
  "x-room-gate-machine-id",
  "x-bb-gate-machine-id",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
]);

// Re-points an installed host daemon at the relay, keeping its host identity, daemon login and threads.
// The installer writes the server URL into both the systemd unit (--server-url, which takes precedence) and
// config.json; both are rewritten, with *.pre-relay copies kept for rollback. bash -s reads this script from
// stdin, so the line after the first `read` is consumed as data (HOST URL KEY) rather than executed.
const ADOPT_SCRIPT = String.raw`set -euo pipefail
unit=$(systemctl --user list-unit-files --no-legend "cloudroom-host-daemon-*-$HOST.service" | awk '{print $1}' | head -n1)
[ -n "$unit" ] || { echo "No Cloudroom host daemon service for $HOST on $(hostname)." >&2; exit 3; }
file=$(systemctl --user show -p FragmentPath --value "$unit")
dir=$(systemctl --user show -p Environment --value "$unit" | tr ' ' '\n' | sed -n 's/^ROOM_DATA_DIR=//p')
[ "$(cat "$dir/host-id" 2>/dev/null)" = "$HOST" ] || { echo "$dir does not belong to $HOST." >&2; exit 3; }
[ -f "$dir/config.json.pre-relay" ] || cp -p "$dir/config.json" "$dir/config.json.pre-relay"
[ -f "$file.pre-relay" ] || cp -p "$file" "$file.pre-relay"
URL="$URL" KEY="$KEY" python3 - "$dir/config.json" <<'PY'
import json, os, sys
path = sys.argv[1]
config = json.load(open(path))
config["serverUrl"] = os.environ["URL"]
config.setdefault("serverHeaders", {})["x-room-local-relay-machine"] = os.environ["KEY"]
tmp = path + ".tmp"
with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as out:
    json.dump(config, out)
os.replace(tmp, path)
PY
sed -i -E "s#--server-url \"[^\"]*\"#--server-url \"$URL\"#" "$file"
systemctl --user daemon-reload
systemctl --user restart "$unit"
echo "$(hostname): $unit now uses $URL"
`;

type Caller = { gate: "machine"; hostId: string } | { gate: "session" };
type Pairing = { code: string; expiresAt: number; attemptsLeft: number };

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
const machineKey = (hostId: string) => `machine:${hostId}`;
const windowKey = (tokenHash: string) => `window:${tokenHash}`;

function readCookie(header: string | undefined): string | undefined {
  for (const part of header?.split(/;\s*/) ?? []) {
    if (part.startsWith(`${COOKIE}=`)) return part.slice(COOKIE.length + 1);
  }
  return undefined;
}

const PAIR_PAGE = `<!doctype html>
<html><head><meta charset="utf-8"><title>Pair with Cloudroom</title>
<style>body{font:15px system-ui;display:grid;place-items:center;height:90vh;background:#111;color:#eee}
form{display:grid;gap:10px;width:300px}input,button{font:inherit;padding:8px;border-radius:6px;border:1px solid #444}
input{background:#222;color:#eee;letter-spacing:2px;text-transform:uppercase}#e{color:#f88;min-height:1em}</style></head>
<body><form id="f"><b>Pair this window with Cloudroom</b>
<span>On the server computer run <code>room-cli local-relay pair</code> and enter the code.</span>
<input id="c" autocomplete="off" autofocus placeholder="XXXX-XXXX"><button>Pair</button><span id="e"></span></form>
<script>document.getElementById("f").onsubmit=async(e)=>{e.preventDefault();
const r=await fetch(${JSON.stringify(PAIR_PATH)},{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({code:document.getElementById("c").value})});
if(r.ok)location.reload();else document.getElementById("e").textContent=(await r.json().catch(()=>({}))).error||"Pairing failed";};</script>
</body></html>`;

export default async function plugin(room: RoomPluginApi) {
  const settings = room.settings.define({
    port: {
      type: "number",
      label: "Relay port",
      description: "Loopback port the relay listens on. Restart Cloudroom after changing it.",
      default: 39880,
    },
  });
  const machines = new Map<string, string>(); // sha256(key) -> hostId
  const windows = new Set<string>(); // sha256(cookie token)
  let pairing: Pairing | null = null;
  let port: number | null = null;

  for (const name of await room.storage.kv.list("machine:")) {
    const key = await room.storage.kv.get<string>(name);
    if (key) machines.set(sha256(key), name.slice("machine:".length));
  }
  for (const name of await room.storage.kv.list("window:")) windows.add(name.slice("window:".length));

  async function issueMachineKey(hostId: string): Promise<string> {
    let key = await room.storage.kv.get<string>(machineKey(hostId));
    if (!key) {
      key = randomBytes(32).toString("base64url");
      await room.storage.kv.set(machineKey(hostId), key);
      machines.set(sha256(key), hostId);
    }
    return key;
  }

  async function forgetMachine(hostId: string): Promise<boolean> {
    const key = await room.storage.kv.get<string>(machineKey(hostId));
    if (key) machines.delete(sha256(key));
    await room.storage.kv.delete(machineKey(hostId));
    return key !== undefined;
  }

  async function adopt(hostId: string): Promise<{ exitCode: number; stdout?: string; stderr?: string }> {
    if (port === null) return { exitCode: 1, stderr: "The local relay is not listening.\n" };
    if (!/^host_[a-z0-9]+$/.test(hostId)) return { exitCode: 2, stderr: "Pass a machine ID (host_...) from `room-cli machine list`.\n" };
    const resource = (await room.experimental_machines.getResource(hostId)) as { target?: unknown } | null;
    if (typeof resource?.target !== "string") {
      return { exitCode: 1, stderr: `${hostId} is not an SSH machine, so the relay cannot re-point it.\n` };
    }
    const key = await issueMachineKey(hostId);
    const ssh = spawn("ssh", ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", resource.target, "bash", "-s"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    ssh.stdout.on("data", (chunk) => (stdout += chunk));
    ssh.stderr.on("data", (chunk) => (stderr += chunk));
    ssh.stdin.end(`read -r HOST URL KEY\n${hostId} ${relayUrl()} ${key}\n${ADOPT_SCRIPT}`);
    const exitCode = await new Promise<number>((resolve) => {
      ssh.on("error", (error) => {
        stderr += `${error.message}\n`;
        resolve(1);
      });
      ssh.on("close", (code) => resolve(code ?? 1));
    });
    return { exitCode, stdout, stderr };
  }

  const relayUrl = () => `http://127.0.0.1:${port}`;
  const relayOrigins = () => new Set([relayUrl(), `http://localhost:${port}`]);

  function identify(request: IncomingMessage): Caller | null {
    const key = request.headers[MACHINE_HEADER];
    if (typeof key === "string") {
      const hostId = machines.get(sha256(key));
      return hostId ? { gate: "machine", hostId } : null;
    }
    const token = readCookie(request.headers.cookie);
    return token && windows.has(sha256(token)) ? { gate: "session" } : null;
  }

  // This plugin's own routes (CLI, settings, RPC) stay with callers on the server computer, so a relayed
  // caller cannot mint window cookies or change the relay.
  const refused = (path: string) => path.startsWith(`/api/v1/plugins/${room.pluginId}/`);

  function forwardHeaders(request: IncomingMessage, caller: Caller, target: URL) {
    const headers: Record<string, string | string[]> = {};
    for (const [name, value] of Object.entries(request.headers)) {
      if (value !== undefined && !CALLER_SET_HEADERS.has(name)) headers[name] = value;
    }
    const otherCookies = headers.cookie
      ?.toString()
      .split(/;\s*/)
      .filter((part) => !part.startsWith(`${COOKIE}=`))
      .join("; ");
    if (otherCookies) headers.cookie = otherCookies;
    else delete headers.cookie;
    // The server's browser guard compares Origin with the address it was reached at.
    if (typeof headers.origin === "string" && relayOrigins().has(headers.origin)) headers.origin = target.origin;
    for (const [name, value] of Object.entries(room.server.experimental_loopbackHeaders)) {
      headers[name.toLowerCase()] = value;
    }
    headers.host = target.host;
    headers["x-room-gate-auth"] = caller.gate;
    if (caller.gate === "machine") headers["x-room-gate-machine-id"] = caller.hostId;
    return headers;
  }

  function send(response: ServerResponse, status: number, body: unknown) {
    response.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
    response.end(JSON.stringify(body));
  }

  async function pair(request: IncomingMessage, response: ServerResponse) {
    const origin = request.headers.origin;
    if (request.method !== "POST" || (origin !== undefined && !relayOrigins().has(origin))) {
      return send(response, 405, { error: "Pair from the relay's own page." });
    }
    let body = "";
    for await (const chunk of request) {
      body += chunk;
      if (body.length > 1024) return send(response, 413, { error: "Request too large" });
    }
    const submitted = String((JSON.parse(body || "{}") as { code?: unknown }).code ?? "")
      .toUpperCase()
      .replace(/[^0-9A-Z]/g, "");
    const current = pairing;
    if (current === null || current.expiresAt < Date.now()) {
      pairing = null;
      return send(response, 403, { error: "No pairing code is active. Run `room-cli local-relay pair` on the server computer." });
    }
    const matches =
      submitted.length === current.code.length &&
      timingSafeEqual(Buffer.from(submitted), Buffer.from(current.code));
    if (!matches) {
      current.attemptsLeft -= 1;
      if (current.attemptsLeft <= 0) pairing = null;
      return send(response, 403, { error: "Wrong code." });
    }
    pairing = null;
    const token = randomBytes(32).toString("base64url");
    const tokenHash = sha256(token);
    await room.storage.kv.set(windowKey(tokenHash), { pairedAt: Date.now() });
    windows.add(tokenHash);
    room.log.info("paired a window");
    response.writeHead(204, {
      "set-cookie": `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${COOKIE_MAX_AGE_S}`,
      "cache-control": "no-store",
    });
    response.end();
  }

  function proxy(request: IncomingMessage, response: ServerResponse, caller: Caller) {
    const target = new URL(room.server.loopbackBaseUrl);
    const upstream = http.request(
      {
        host: target.hostname,
        port: target.port,
        method: request.method,
        path: request.url,
        headers: forwardHeaders(request, caller, target),
      },
      (reply) => {
        response.writeHead(reply.statusCode ?? 502, reply.headers);
        reply.pipe(response);
      },
    );
    upstream.on("error", (error) => {
      if (response.headersSent) response.destroy();
      else send(response, 502, { error: `Cloudroom server unreachable: ${error.message}` });
    });
    response.on("close", () => upstream.destroy());
    request.pipe(upstream);
  }

  async function handle(request: IncomingMessage, response: ServerResponse) {
    const path = new URL(request.url ?? "/", "http://relay").pathname;
    if (path === PAIR_PATH) return pair(request, response);
    const caller = identify(request);
    if (caller === null) {
      if (request.method === "GET" && request.headers.accept?.includes("text/html")) {
        response.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
        return response.end(PAIR_PAGE);
      }
      return send(response, 401, { error: "Pair this window, or use a machine key from this server." });
    }
    if (refused(path)) return send(response, 403, { error: "This command only runs on the server computer." });
    proxy(request, response, caller);
  }

  // Upgraded sockets leave the HTTP server's connection tracking, so closeAllConnections() does not reach them.
  const upgradedSockets = new Set<Duplex>();

  function upgrade(request: IncomingMessage, socket: Duplex, head: Buffer) {
    const caller = identify(request);
    const path = new URL(request.url ?? "/", "http://relay").pathname;
    if (caller === null || refused(path)) {
      socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
      return;
    }
    const target = new URL(room.server.loopbackBaseUrl);
    const upstream = net.connect(Number(target.port), target.hostname, () => {
      const lines = [`${request.method} ${request.url} HTTP/1.1`];
      for (const [name, value] of Object.entries(forwardHeaders(request, caller, target))) {
        for (const one of [value].flat()) lines.push(`${name}: ${one}`);
      }
      upstream.write(`${lines.join("\r\n")}\r\n\r\n`);
      if (head.length > 0) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upgradedSockets.add(socket).add(upstream);
    const close = () => {
      upstream.destroy();
      socket.destroy();
      upgradedSockets.delete(socket);
      upgradedSockets.delete(upstream);
    };
    upstream.on("error", close).on("close", close);
    socket.on("error", close).on("close", close);
  }

  room.background.service("listener", {
    async start(signal) {
      const wanted = (await settings.get()).port;
      const server = http.createServer((request, response) => {
        handle(request, response).catch((error: unknown) => {
          room.log.warn(`relay request failed: ${error instanceof Error ? error.message : String(error)}`);
          if (!response.headersSent) send(response, 500, { error: "Relay error" });
          else response.destroy();
        });
      });
      server.on("upgrade", upgrade);
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(wanted, "127.0.0.1", () => resolve());
      });
      port = wanted;
      room.experimental_serverAccess.recheck();
      room.log.info(`listening on ${relayUrl()}`);
      await new Promise<void>((resolve) => {
        if (signal.aborted) resolve();
        else signal.addEventListener("abort", () => resolve(), { once: true });
      });
      port = null;
      room.experimental_serverAccess.recheck();
      server.closeAllConnections();
      for (const socket of upgradedSockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  });

  room.experimental_serverAccess.register({
    id: "local-relay",
    displayName: "Local relay (SSH tunnel)",
    description: "Machines reach this server at 127.0.0.1 on the relay port, carried by an SSH reverse tunnel.",
    availability: () =>
      port === null
        ? { status: "unavailable", message: "The local relay is not listening." }
        : { status: "available", serverUrl: relayUrl() },
    async acquire({ hostId, signal }) {
      signal.throwIfAborted();
      if (port === null) return { status: "failed", message: "The local relay is not listening." };
      return { id: hostId, serverUrl: relayUrl(), headers: { [MACHINE_HEADER]: await issueMachineKey(hostId) } };
    },
    async release({ hostId }) {
      await forgetMachine(hostId);
    },
  });

  room.cli.register({
    name: "local-relay",
    summary: "Pair windows with this server's local relay and show its status",
    commands: [
      { name: "pair", summary: "Print a one-time code that pairs one window (10 minutes)", usage: "room-cli local-relay pair" },
      { name: "status", summary: "Show the relay port, paired windows and machine keys", usage: "room-cli local-relay status" },
      { name: "forget-windows", summary: "Sign out every paired window", usage: "room-cli local-relay forget-windows" },
      {
        name: "adopt",
        summary: "Re-point an enrolled SSH machine at the relay, keeping its ID and threads",
        usage: "room-cli local-relay adopt <host-id>",
      },
      {
        name: "forget-machine",
        summary: "Revoke a machine's relay key (adopted machines keep theirs after removal otherwise)",
        usage: "room-cli local-relay forget-machine <host-id>",
      },
    ],
    async run(argv) {
      const [command] = argv;
      if (command === "adopt" && argv[1]) return adopt(argv[1]);
      if (command === "forget-machine" && argv[1]) {
        const had = await forgetMachine(argv[1]);
        return { exitCode: 0, stdout: had ? `Revoked the relay key for ${argv[1]}.\n` : `${argv[1]} had no relay key.\n` };
      }
      if (command === "pair") {
        const code = Array.from({ length: 8 }, () => CODE_ALPHABET[randomInt(CODE_ALPHABET.length)]).join("");
        pairing = { code, expiresAt: Date.now() + PAIR_TTL_MS, attemptsLeft: PAIR_ATTEMPTS };
        const where = port === null ? "the relay (not listening yet)" : relayUrl();
        return {
          exitCode: 0,
          stdout: `Pairing code: ${code.slice(0, 4)}-${code.slice(4)}\nOpen ${where} in the window (through its SSH forward) and enter it. Valid for 10 minutes, one window.\n`,
        };
      }
      if (command === "status") {
        return {
          exitCode: 0,
          stdout:
            `Listening: ${port === null ? "no" : relayUrl()}\n` +
            `Paired windows: ${windows.size}\n` +
            `Machine keys: ${[...machines.values()].join(", ") || "none"}\n`,
        };
      }
      if (command === "forget-windows") {
        for (const tokenHash of windows) await room.storage.kv.delete(windowKey(tokenHash));
        const count = windows.size;
        windows.clear();
        return { exitCode: 0, stdout: `Signed out ${count} window(s).\n` };
      }
      return { exitCode: 2, stderr: "Usage: room-cli local-relay pair|status|forget-windows|adopt <host-id>|forget-machine <host-id>\n" };
    },
  });
}
