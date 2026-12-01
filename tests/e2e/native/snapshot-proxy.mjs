// What the cloudflared quick tunnel points at, and the only thing it exposes: `GET /api/v1/policy/snapshot`
// carrying this run's throwaway service key (the one call a native probation makes to the policy server).
// Everything else is refused here and never reaches the real server. `forward(authorization)` asks the real
// server and answers {status, contentType, body}. The log records, for each request, the job label
// (X-Native-Job, set by the jobs' own probe), the tunnel client's address (Cf-Connecting-Ip), whether the key
// was right and what was answered, so the real-server job can prove who talked to it.
import { timingSafeEqual } from "node:crypto";
import http from "node:http";
import { jobKey } from "./rendezvous.mjs";

export const SNAPSHOT_PATH = "/api/v1/policy/snapshot";

const sameKey = (given, key) => {
  const a = Buffer.from(given ?? ""), b = Buffer.from(`Bearer ${key}`);
  return a.length === b.length && timingSafeEqual(a, b);
};

export async function startSnapshotProxy({ key, labels = [], forward, host = "127.0.0.1", port = 0, maxLog = 10_000 }) {
  const log = [];
  const derived = labels.map((label) => [label, jobKey(key, label)]);
  let dropped = 0; // the tunnel is public: unauthenticated requests are logged only up to maxLog, then counted
  const server = http.createServer(async (req, res) => {
    const entry = {
      at: new Date().toISOString(), method: req.method, path: req.url,
      label: req.headers["x-native-job"] ?? null, cfIp: req.headers["cf-connecting-ip"] ?? null,
      keyOk: false, via: null, status: 0,
    };
    // The throwaway key proves the caller holds it; a job's derived key also says which job (`via`). Each is compared in
    // constant time against every candidate, and only the throwaway key ever goes upstream.
    const auth = req.headers.authorization;
    const matched = derived.filter(([, derivedKey]) => sameKey(auth, derivedKey));
    entry.keyOk = sameKey(auth, key) || matched.length > 0;
    entry.via = matched[0]?.[0] ?? null;
    if (entry.keyOk || log.length < maxLog) log.push(entry); else dropped++;
    const answer = (status, body = "", type = "text/plain") => { entry.status = status; res.writeHead(status, { "content-type": type, "content-length": Buffer.byteLength(body) }); res.end(body); };
    req.resume();
    if (req.method !== "GET" || req.url !== SNAPSHOT_PATH) return answer(404, "not found\n");
    if (!entry.keyOk) return answer(401, "unauthorized\n");
    try {
      const upstream = await forward(`Bearer ${key}`);
      entry.status = upstream.status;
      res.writeHead(upstream.status, { "content-type": upstream.contentType ?? "application/json", "content-length": upstream.body.length });
      res.end(upstream.body);
    } catch {
      answer(502, "bad gateway\n");
    }
  });
  await new Promise((resolve) => server.listen(port, host, resolve));
  return {
    port: server.address().port,
    address: server.address().address,
    log,
    dropped: () => dropped,
    close: () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections?.(); }),
  };
}
