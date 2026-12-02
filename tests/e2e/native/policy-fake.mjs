// A stand-in for the management server's sync API, for the one thing a lane cannot get from the product alone: a managed firewall that
// receives a settings push writes the overlay and exits 75 (C105, src/tasks/policy_sync.rs). The real server needs a database and a
// portal; the firewall asks it exactly one question, POST /api/v1/sync/changes (crates/probation-policy/src/api.rs, ChangesRequest and
// ChangesResponse), with the firewall token as a bearer. This answers that call and nothing else (every other path is 404, which the
// firewall reads as a refused request, never as authority), records each report, and attaches the pending push to the answer for as
// long as the firewall reports another settings revision (the real server's rule).
import { createServer as createHttp } from "node:http";
import { createServer as createHttps } from "node:https";

/// `tls`: { key, cert } PEM or { pfx, passphrase } for https (the firewall requires https, loopback included); absent serves plain http,
/// which the unit tests use. Resolves once listening on 127.0.0.1 with a free port.
export async function startPolicyFake({ token, tls } = {}) {
  const reports = [];
  const refused = [];
  let pending = null;
  const handler = (request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      const send = (status, body) => { response.writeHead(status, { "content-type": "application/json" }); response.end(body === undefined ? "" : JSON.stringify(body)); };
      if (request.method !== "POST" || request.url !== "/api/v1/sync/changes") return send(404);
      if (request.headers.authorization !== `Bearer ${token}`) { refused.push(request.headers.authorization ?? null); return send(401); }
      let asked;
      try { asked = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return send(400); }
      reports.push({ since: asked.since, settings_revision: asked.report?.settings_revision, failed_revision: asked.report?.failed_revision ?? null, last_apply_error: asked.report?.last_apply_error ?? null });
      const push = pending && pending.revision !== asked.report?.settings_revision ? pending : null;
      // `network_lock: []` is the whole (empty) table; the cursor never moves, so nothing else is ever "changed".
      send(200, { revision: 1, changed_keys: [], changed_layers: [], changed_places: [], changed_limits: [], network_lock: [], settings: push, reset: false, retired: false });
    });
  };
  const server = tls ? createHttps(tls, handler) : createHttp(handler);
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  const { port } = server.address();
  return {
    port,
    url: `${tls ? "https" : "http"}://127.0.0.1:${port}`,
    /// Every check-in so far, oldest first.
    reports,
    /// The Authorization headers that were refused.
    refused,
    /// From now on the answer carries this push until the firewall reports its revision.
    push(settings) { pending = settings; },
    close: () => new Promise((resolve) => { server.close(() => resolve()); server.closeAllConnections?.(); }),
  };
}
