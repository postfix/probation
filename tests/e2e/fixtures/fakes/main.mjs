// Every fake upstream in one stdlib-only Node process: the package registries (npm, PyPI,
// RubyGems, Cargo, Go, NuGet, Maven, Conan, OCI), OSV, the leaked-password range API, the
// OIDC IdP, the SIEM sink and the certificate issuers with OCSP. They serve https :443
// (E2E_HTTPS_PORT overrides) under their real names, the `hosts` map below says which name
// is which fake (compose gives this container those names as network aliases on the
// public-range e2e network). Plain http :8080 (E2E_CONTROL_PORT overrides) is the control
// API the harness sets their state through:
//
//   POST /reset                       seed state back, faults and logs cleared
//   GET  /log?host=                   every request served: {at, host, method, path, status, fault}
//   POST /faults {faults: [...]}      replace the fault list ([] clears); see `fault` below
//   POST /npm/publish {...}           Npm.publish; answers the version's dist
//   POST /pypi/publish {...}          Pypi.publish; answers the files made
//   POST /rubygems/publish {...}      RubyGems.publish; answers the gem made
//   POST /go/publish {...}            Go.publish; answers the module version made
//   GET  /go/sumdb                    every request the fake checksum database (sum.golang.org) got
//   POST /nuget/publish {...}         NuGet.publish; answers the package version made
//   POST /maven/publish {...}         Maven.publish; answers the version (or snapshot build) made
//   POST /oci/publish-foreign {repo, tag, image}   the same image with its layer named by a download URL on mcr.microsoft.com (a foreign layer)
//   POST /oci/publish {repo, tag, image, host?}   (host "ghcr.io": the second registry, whose repositories are its own) serves the REAL tiny image hello-1 or hello-2 of fixtures/oci as repo:tag on the fake Docker Hub
//   POST /oci/move {repo, tag, image}      points a tag at another image
//   GET  /oci/writes                       every write the fake registry-1.docker.io received (method, path, authorization, bytes)
//   GET  /oci/seen                         every request any of its three hosts received (host, method, path, authorization)
//   GET  /oci/tokens                       every token request the fake auth.docker.io received (scope, service, basic)
//   POST /maven/plugin {...}          a plugin the fake serves in its group's metadata
//   POST /conan/publish {name, version, ageSeconds, binaries: {pkgid: ageSeconds}}   serves the real hello/1.0 or hello/2.0 files of fixtures/conan
//   POST /conan/age {name, version, ageSeconds}   dates every revision of name/version that long ago (a REAL `conan upload` dates them now)
//   GET  /conan/writes                every upload-endpoint call the fake center2.conan.io received (method, path, authorization, bytes)
//   GET  /maven/writes                every deploy-endpoint call the fake repo.maven.apache.org received (method, path, authorization, size)
//   POST /nuget/vulnerability {...}   a vulnerable range the fake vulnerability database reports
//   GET  /nuget/writes                every publish-endpoint call the fake www.nuget.org received (key, authorization, size)
//   POST /cargo/publish {...}         Cargo.publish; answers the crate made
//   GET  /cargo/writes                every registry-API call the fake crates.io received (publish, yank, owners, search)
//   POST /cargo/index {name}          the index file the fake serves for a crate (text)
//   GET  /rubygems/writes             every `gem push`/`gem yank` the fake received
//   POST /osv/flag {...}              Osv.flag
//   GET  /osv/queries                 every querybatch query received
//   POST /hibp/leak {password}        add a leaked password
//   POST /oidc/next {...}             Oidc.next
//   POST /oidc/rotate                 new IdP signing key
//   GET  /siem/batches                every batch the log collector (fakes.e2e.test/siem) got
//
// A fault is {host?, path? (prefix), method?, conditional?, mode, times?, ...}; the
// first that matches a request applies, `times` (default unlimited) counts down.
// `conditional: false` matches only requests without If-None-Match (an origin that is
// down behind a CDN still answering revalidations with 304), `true` only those with it.
// Modes:
//   status   answer `status` (with `retryAfter` as Retry-After) and a short body
//   delay    answer normally after `ms`
//   hold     wait for POST /holds/release (at most 60 seconds), then answer normally
//   hang     never answer; the connection stays open until the client gives up
//   reset    close the connection without answering
//   slow     answer normally, `bytesPerSecond` at a time
//   stall    send the headers and the first `afterBytes` of the body, then hang
//   corrupt  answer with one byte of the body flipped
//   novalidators  answer without ETag and never 304

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { Cargo } from "./cargo.mjs";
import { Go } from "./go.mjs";
import { NuGet } from "./nuget.mjs";
import { Maven } from "./maven.mjs";
import { Conan } from "./conan.mjs";
import { Hibp } from "./hibp.mjs";
import { Issuer } from "./issuer.mjs";
import { Npm } from "./npm.mjs";
import { Oidc } from "./oidc.mjs";
import { Oci } from "./oci.mjs";
import { Osv } from "./osv.mjs";
import { Pypi } from "./pypi.mjs";
import { RubyGems } from "./rubygems.mjs";
import { Siem } from "./siem.mjs";

const TLS_DIR = process.env.E2E_TLS_DIR ?? "/e2e/tls";
const fakes = { npm: new Npm(), npmB: new Npm("https://registry-b.e2e.test"), pypi: new Pypi(), rubygems: new RubyGems(), cargo: new Cargo(), go: new Go(), nuget: new NuGet(), maven: new Maven(), conan: new Conan(), oci: new Oci(), osv: new Osv(), hibp: new Hibp(), oidc: new Oidc(), siem: new Siem() };
const issuers = { a: new Issuer("a"), b: new Issuer("b") };
const hosts = {
  "registry.npmjs.org": fakes.npm,
  "registry-b.e2e.test": fakes.npmB,
  "private-registry.e2e.test": fakes.npmB,
  "pypi.org": fakes.pypi,
  "rubygems.org": fakes.rubygems,
  "index.crates.io": fakes.cargo,
  "static.crates.io": fakes.cargo,
  "crates.io": fakes.cargo,
  "proxy.golang.org": fakes.go,
  "sum.golang.org": fakes.go,
  "api.nuget.org": fakes.nuget,
  "azuresearch-usnc.nuget.org": fakes.nuget,
  "www.nuget.org": fakes.nuget,
  "repo.maven.apache.org": fakes.maven,
  "center2.conan.io": fakes.conan,
  "registry-1.docker.io": fakes.oci,
  "auth.docker.io": fakes.oci,
  "production.cloudfront.docker.com": fakes.oci,
  "mcr.microsoft.com": fakes.oci,
  "ghcr.io": fakes.oci,
  "files.pythonhosted.org": fakes.pypi,
  "api.osv.dev": fakes.osv,
  "api.pwnedpasswords.com": fakes.hibp,
  "idp.e2e.test": fakes.oidc,
  "accounts.google.com": fakes.oidc,
  "fakes.e2e.test": fakes.siem,
};
let faults = [];
let log = [];
const hanging = new Set();
const held = new Set();

function releaseHeld() {
  for (const release of held) release();
}

function hold() {
  return new Promise((resolve) => {
    const release = () => {
      clearTimeout(timer);
      held.delete(release);
      resolve();
    };
    const timer = setTimeout(release, 60_000);
    held.add(release);
  });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function fault(host, req) {
  const found = faults.find(
    (f) =>
      (!f.host || f.host === host) &&
      (!f.path || req.url.startsWith(f.path)) &&
      (!f.method || f.method === req.method) &&
      (f.conditional === undefined || f.conditional === Boolean(req.headers["if-none-match"])),
  );
  if (found && found.times !== undefined && --found.times <= 0) faults = faults.filter((f) => f !== found);
  return found;
}

function hang(req) {
  hanging.add(req.socket);
  req.socket.on("close", () => hanging.delete(req.socket));
}

async function serve(req, res) {
  const host = (req.headers.host ?? "").replace(/:\d+$/, "");
  // Only the two signed-delete destinations the scenarios approve are redacted (host and path
  // prefix each; the second only when it really carries the signed query), so the redaction cannot hide an unrelated request in the egress inventory.
  const signedDelete = (host === "registry-b.e2e.test" && req.url.startsWith("/extra/case/"))
    || (host === "registry.npmjs.org" && req.url.startsWith("/custom/case/") && req.url.includes("?sig="));
  const entry = { at: new Date().toISOString(), host, method: req.method,
    peer: req.socket.remoteAddress,
    path: signedDelete ? `${req.url.split("?")[0]}?<redacted>` : req.url,
    signedQueryValid: signedDelete && new URL(req.url, `https://${host}`).searchParams.get("sig") === "d41-signed-secret",
    status: 0,
    contentEncoding: req.headers["content-encoding"] ?? "none",
    credential: req.headers.authorization === "Bearer e2e-owner" ? "developer-owner"
      : req.headers.authorization === "Bearer e2e-denied" ? "developer-denied"
      : req.headers.authorization === "Basic ZTJlLW93bmVyOmUyZS1wYXNzd29yZA==" ? "developer-basic"
      : req.headers.authorization?.startsWith("Bearer prb_") ? "policy-key"
      : req.headers.authorization ? "other" : "none" };
  log.push(entry);
  const body = await readBody(req);
  entry.bodyBytes = body.length;
  const f = fault(host, req);
  entry.fault = f?.mode;
  if (f?.mode === "hang") return hang(req);
  if (f?.mode === "reset") return req.socket.destroy();
  if (f?.mode === "delay") await sleep(f.ms ?? 1000);
  if (f?.mode === "hold") await hold();
  let answer;
  if (f?.mode === "status") {
    answer = { status: f.status ?? 503, headers: f.retryAfter ? { "retry-after": String(f.retryAfter) } : {}, body: `fault ${f.status ?? 503}\n` };
  } else if (f?.mode === "json") {
    answer = { status: f.status ?? 200, headers: { "content-type": "application/json" }, body: JSON.stringify(f.body ?? {}) };
  } else if (f?.mode === "redirect") {
    answer = { status: 302, headers: { location: f.location }, body: "redirect\n" };
  } else if (f?.mode === "oversize") {
    answer = { status: 200, headers: { "content-type": "application/octet-stream" }, body: Buffer.alloc(f.bytes, 120) };
  } else if (host in { "ocsp-a.e2e.test": 1, "ocsp-b.e2e.test": 1, "private-ocsp.e2e.test": 1 } && req.method === "POST" && req.url === "/status") {
    const issuer = issuers[host === "ocsp-b.e2e.test" ? "b" : "a"];
    const signer = issuer.statusMode === "wrong-issuer" ? issuers[issuer.name === "a" ? "b" : "a"] : issuer;
    answer = { status: 200, headers: { "content-type": "application/ocsp-response" }, body: await signer.respond(body) };
  } else if (host === "private-registry.e2e.test" && req.method === "POST" && req.url === "/") {
    answer = fakes.pypi.handle(req, req.url, host, body);
  } else {
    const fake = hosts[host];
    answer = fake ? fake.handle(req, req.url, host, body) : { status: 404, body: `no fake for ${host}\n` };
  }
  if (f?.mode === "omit-revision" && answer.status >= 200 && answer.status < 300) {
    const value = JSON.parse(answer.body);
    delete value.rev;
    answer.body = JSON.stringify(value);
  }
  let bytes = Buffer.from(answer.body ?? "");
  const headers = { ...answer.headers };
  if (answer.status === 200 && req.method === "GET" && f?.mode !== "novalidators") {
    headers.etag = `"${createHash("sha1").update(bytes).digest("hex")}"`;
    if (req.headers["if-none-match"] === headers.etag) {
      answer = { status: 304 };
      bytes = Buffer.alloc(0);
    }
  }
  if (f?.mode === "corrupt" && bytes.length) bytes[bytes.length - 1] ^= 1;
  entry.status = answer.status;
  // (a HEAD answer states the length the GET would have, which is what a real registry does and containerd reads)
  if (!(req.method === "HEAD" && headers["content-length"] !== undefined)) headers["content-length"] = bytes.length;
  res.writeHead(answer.status, headers);
  if (f?.mode === "stall") {
    res.write(bytes.subarray(0, f.afterBytes ?? 0));
    return hang(req);
  }
  if (f?.mode === "slow") {
    const step = Math.max(1, Math.floor((f.bytesPerSecond ?? 1024) / 10));
    for (let at = 0; at < bytes.length && !res.destroyed; at += step) {
      res.write(bytes.subarray(at, at + step));
      await sleep(100);
    }
    return res.end();
  }
  res.end(bytes);
}

const control = {
  "POST /reset": () => {
    for (const fake of Object.values(fakes)) fake.reset();
    for (const issuer of Object.values(issuers)) issuer.reset();
    faults = [];
    log = [];
    releaseHeld();
    for (const socket of hanging) socket.destroy();
    return { ok: true };
  },
  "GET /log": (_, url) => log.filter((e) => !url.searchParams.get("host") || e.host === url.searchParams.get("host")),
  "POST /faults": (body) => {
    faults = body.faults ?? [];
    releaseHeld();
    for (const socket of hanging) socket.destroy();
    return { ok: true };
  },
  "POST /holds/release": () => (releaseHeld(), { ok: true }),
  "POST /npm/publish": (body) => fakes.npm.publish(body),
  "POST /npm-b/publish": (body) => fakes.npmB.publish(body),
  "POST /issuer/issue": (body) => issuers[body.issuer]?.issue(body.memberUuid, body.aiaUrl) ?? (() => { throw new Error("unknown issuer"); })(),
  "POST /issuer/revoke": (body) => issuers[body.issuer]?.revoke(body.id) ?? (() => { throw new Error("unknown issuer"); })(),
  "POST /issuer/mode": (body) => issuers[body.issuer]?.mode(body.mode) ?? (() => { throw new Error("unknown issuer"); })(),
  "POST /pypi/publish": (body) => fakes.pypi.publish(body),
  "POST /rubygems/publish": (body) => fakes.rubygems.publish(body),
  "GET /rubygems/writes": () => fakes.rubygems.writes,
  "POST /go/publish": (body) => fakes.go.publish(body),
  "GET /go/sumdb": () => fakes.go.sumdb,
  "POST /nuget/publish": (body) => fakes.nuget.publish(body),
  "POST /nuget/vulnerability": (body) => fakes.nuget.vulnerability(body),
  "GET /nuget/writes": () => fakes.nuget.writes,
  "POST /maven/publish": (body) => fakes.maven.publish(body),
  "POST /maven/plugin": (body) => fakes.maven.plugin(body),
  "GET /maven/writes": () => fakes.maven.writes,
  "POST /oci/publish": (body) => fakes.oci.publish(body),
  "POST /oci/publish-foreign": (body) => fakes.oci.publishForeign(body),
  "POST /oci/move": (body) => fakes.oci.move(body),
  "GET /oci/writes": () => fakes.oci.writes,
  "GET /oci/seen": () => fakes.oci.seen,
  "GET /oci/tokens": () => fakes.oci.tokens,
  "POST /conan/publish": (body) => fakes.conan.publish(body),
  "POST /conan/age": (body) => fakes.conan.age(body),
  "GET /conan/writes": () => fakes.conan.writes,
  "POST /cargo/publish": (body) => fakes.cargo.publish(body),
  "GET /cargo/writes": () => fakes.cargo.writes,
  "POST /cargo/index": (body) => ({ index: fakes.cargo.index(body.name) }),
  "POST /osv/flag": (body) => (fakes.osv.flag(body), { ok: true }),
  "GET /osv/queries": () => fakes.osv.queries,
  "POST /hibp/leak": (body) => (fakes.hibp.leak(body.password), { ok: true }),
  "POST /oidc/next": (body) => (fakes.oidc.next(body), { ok: true }),
  "POST /oidc/rotate": () => (fakes.oidc.rotate(), { ok: true }),
  "GET /siem/batches": () => fakes.siem.batches,
  "GET /health": () => ({ ok: true }),
};

async function controlServe(req, res) {
  const url = new URL(req.url, "http://fakes");
  const route = control[`${req.method} ${url.pathname}`];
  try {
    if (!route) throw Object.assign(new Error(`no route ${req.method} ${url.pathname}`), { status: 404 });
    const raw = (await readBody(req)).toString();
    const answer = await route(raw ? JSON.parse(raw) : {}, url);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(answer));
  } catch (err) {
    res.writeHead(err.status ?? 400, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: err.message }));
  }
}

const tls = { cert: readFileSync(`${TLS_DIR}/cert.pem`), key: readFileSync(`${TLS_DIR}/key.pem`) };
const report = (err, res) => {
  console.error(err);
  if (!res.headersSent) res.writeHead(500).end();
};
https.createServer(tls, (req, res) => serve(req, res).catch((err) => report(err, res))).listen(Number(process.env.E2E_HTTPS_PORT ?? 443));
http.createServer((req, res) => controlServe(req, res).catch((err) => report(err, res))).listen(Number(process.env.E2E_CONTROL_PORT ?? 8080));
console.log("fakes listening");
