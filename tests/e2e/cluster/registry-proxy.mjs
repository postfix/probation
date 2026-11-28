// The header-recording front of the kind lane's private registry (LANE=cluster, registry-lib.sh `pull_through_service`).
//
//   node tests/e2e/cluster/registry-proxy.mjs --listen ADDRESS:PORT --upstream ADDRESS:PORT --name private.kind.test \
//        --cert reg.crt --key reg.key --ca ca.crt
//
// Every request to private.kind.test:5000 in the cluster lane arrives here: TLS is terminated with the lane CA's leaf (reg.crt, the registry's own
// certificate), so the service's and containerd's trust stay as they are, and the request is forwarded unchanged to the registry over TLS (trusting
// the lane CA). One JSON line per request goes to standard output (`docker logs` of its container): method, path, the client's own source address, user agent, the Authorization scheme and
// SHA-256 digests of its credential (for Basic also of the user and of the password) and of every header's value. No header is written raw. The
// client's address goes to the registry as X-Forwarded-For (replacing any the client sent), which registry 2.8 logs as http.request.remoteaddr, so
// the registry's own log keeps naming the real client. Node's standard library only.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import https from "node:https";

const args = Object.fromEntries(process.argv.slice(2).reduce((pairs, word, at, all) => (word.startsWith("--") ? [...pairs, [word.slice(2), all[at + 1]]] : pairs), []));
for (const name of ["listen", "upstream", "name", "cert", "key", "ca"]) {
  if (!args[name]) {
    console.error(`registry-proxy: --${name} is required`);
    process.exit(2);
  }
}
const split = (hostPort) => {
  const at = hostPort.lastIndexOf(":");
  return [hostPort.slice(0, at), Number(hostPort.slice(at + 1))];
};
const [listenHost, listenPort] = split(args.listen);
const [upstreamHost, upstreamPort] = split(args.upstream);
const ca = readFileSync(args.ca);
const sha = (text) => (text === undefined ? null : createHash("sha256").update(text).digest("hex"));

/// What the Authorization header carried, as digests: {scheme, credential_sha256, basic_user_sha256, basic_password_sha256}.
function credentialOf(header) {
  if (!header) return { scheme: "none", credential_sha256: null, basic_user_sha256: null, basic_password_sha256: null };
  const space = header.indexOf(" ");
  const scheme = space < 0 ? header : header.slice(0, space);
  const credential = space < 0 ? "" : header.slice(space + 1).trim();
  let user;
  let password;
  if (scheme.toLowerCase() === "basic") {
    const decoded = Buffer.from(credential, "base64").toString("utf8");
    const colon = decoded.indexOf(":");
    user = colon < 0 ? decoded : decoded.slice(0, colon);
    password = colon < 0 ? "" : decoded.slice(colon + 1);
  }
  return { scheme, credential_sha256: sha(credential), basic_user_sha256: sha(user), basic_password_sha256: sha(password) };
}

const record = (entry) => process.stdout.write(`${JSON.stringify(entry)}\n`);

https
  .createServer({ cert: readFileSync(args.cert), key: readFileSync(args.key) }, (req, res) => {
    const entry = {
      time: new Date().toISOString(),
      method: req.method,
      path: req.url,
      source: req.socket.remoteAddress,
      user_agent: req.headers["user-agent"] ?? "",
      ...credentialOf(req.headers.authorization),
      header_sha256: Object.fromEntries(Object.entries(req.headers).map(([name, value]) => [name, sha(String(value))])),
    };
    const headers = { ...req.headers, "x-forwarded-for": req.socket.remoteAddress };
    const upstream = https.request(
      { host: upstreamHost, port: upstreamPort, servername: args.name, ca, method: req.method, path: req.url, headers },
      (answer) => {
        record({ ...entry, status: answer.statusCode });
        res.writeHead(answer.statusCode, answer.headers);
        answer.pipe(res);
      },
    );
    upstream.on("error", (error) => {
      record({ ...entry, status: 502, error: error.code ?? String(error) });
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(upstream);
  })
  .listen(listenPort, listenHost, () => console.error(`registry-proxy: listening on ${args.listen}, forwarding to ${args.upstream}`));
