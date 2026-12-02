// The e2e stack's lifecycle: compose with docker or podman, the operator's one-time
// steps (docs/management-server.md), and the controls scenarios use on it.

import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { Authenticator, Portal, between, configure, expect, hidden, request } from "./net.mjs";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const COMPOSE_DIR = join(ROOT, "tests/e2e/compose");
export const OPERATOR_EMAIL = "ops@example.com";
/// The managed firewalls' sync interval: short, so waits for propagation stay short.
export const SYNC_INTERVAL = 10;
/// A gateway log that shows nginx ran out of connections: it reset live tunnels, so the scenario's result cannot be trusted.
export function gatewayLogProblem(text) {
  return /worker_connections are not enough/.test(text)
    ? "gateway nginx logged \"worker_connections are not enough\": the e2e gateway ran out of connection slots (raise worker_connections in compose/gateway-nginx.conf)"
    : null;
}

/// make-ca.sh issues 7-day certificates. A kept work directory is reused only while both certificates
/// have at least this long left: twice the longest CI job (180 minutes), so no suite starts with a
/// certificate that dies mid-run.
export const CA_MIN_REMAINING_SECONDS = 6 * 3600;

/// True when `openssl x509 -checkend` says the certificate expires within `seconds`, or cannot be read.
export function certExpiresWithin(file, seconds) {
  return spawnSync(process.env.OPENSSL ?? "openssl", ["x509", "-checkend", String(seconds), "-noout", "-in", file], { stdio: "ignore" }).status !== 0;
}

/// Why the kept CA must be made again, or null when it can be reused.
export function caFixtureStaleReason({ exists, stamp, sourceHash, expiring }) {
  if (!exists) return "ca.pem is missing";
  if (stamp !== sourceHash) return "make-ca.sh changed";
  if (expiring) return "a certificate expires within the margin";
  return null;
}

const CORE = ["postgres", "gateway", "mail", "bridge"];
const CLIENTS = ["client-npm", "client-pip", "client-uv", "client-twine", "client-ruby", "client-cargo", "client-go", "client-nuget", "client-maven", "client-conan", "client-oci"];
const NIGHTLY_CLIENTS = [
  "client-npm10",
  "client-npm11",
  "client-js",
  "client-yarn-berry",
  "client-bun",
  "client-pip-previous",
  "client-poetry",
];

/// Polls `check` (truthy = done) every `every` ms until `timeout` ms pass.
export async function waitFor(what, check, { timeout = 60_000, every = 500 } = {}) {
  const deadline = Date.now() + timeout;
  let last;
  for (;;) {
    try {
      const done = await check();
      if (done) return done;
    } catch (err) {
      last = err;
    }
    if (Date.now() > deadline) throw new Error(`${what}: not within ${timeout} ms${last ? ` (${last.message})` : ""}`);
    await sleep(every);
  }
}

/// Host-network waits recorded by settleHostNetwork (run.mjs writes them into harness-events.json and the summary line).
export const hostNetworkSettles = [];

const ipRun = (args) => spawnSync("ip", args, { encoding: "utf8" });

/// Every container Docker starts brings up a host veth whose IPv6 link-local address stays tentative for 1-2 s; when DAD ends the
/// kernel sends RTM_NEWADDR, which Chromium treats as a network change (ERR_NETWORK_CHANGED on connects in flight). So browser work
/// waits until no tentative address is left. Instant when `ip` is missing or fails (rootless podman). `run`, `every`, `timeout` and
/// `settles` are seams for tests.
export async function settleHostNetwork({ run = ipRun, timeout = 10_000, every = 100, settles = hostNetworkSettles } = {}) {
  const tentative = () => {
    const r = run(["-6", "-o", "addr", "show", "tentative", "-dadfailed"]);
    return r.error || r.status !== 0 ? "" : (r.stdout ?? "").trim();
  };
  let addresses = tentative();
  if (!addresses) return;
  const waitedOn = addresses;
  const started = Date.now();
  try {
    await waitFor("host network", () => !(addresses = tentative()), { timeout, every });
  } catch {
    throw new Error(`harness setup: host network did not settle within ${timeout} ms; tentative addresses:\n${addresses}`);
  }
  settles.push({ waitedMs: Date.now() - started, addresses: waitedOn });
}

/// On ERR_NETWORK_CHANGED, writes the host's addresses next to the scenario's logs (diagnosis only; the scenario is not retried).
export function dumpAddrOnNetworkChanged(err, dir, run = ipRun) {
  if (!/ERR_NETWORK_CHANGED/.test(`${err?.message ?? err}`)) return;
  const r = run(["-o", "addr"]);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "ip-addr.txt"), r.error ? String(r.error) : `${r.stdout ?? ""}${r.stderr ?? ""}`);
}

/// The summary line of what the harness did that a green result could hide.
export function harnessEventsLine({ upRetries, netResends, purgedDnsRecords, hostNetworkSettles: settles }) {
  return `e2e: harness events: ${upRetries.length} stack-up retries${upRetries.map((r) => ` [attempt ${r.attempt}: ${r.error}]`).join("")}, ${netResends} idempotent resends, ${purgedDnsRecords.length} stale DNS records removed, ${settles.length} host-network settles${settles.map((s) => ` [${s.waitedMs} ms: ${s.addresses.replace(/\s+/g, " ")}]`).join("")}`;
}

/// The DNS server the gateway's nginx asks for the upstream names. Docker's embedded DNS is at 127.0.0.11; Podman's
/// answers on the network's gateway address. `E2E_RESOLVER` overrides.
export function resolverFor({ versionText, net, override }) {
  if (override) return override;
  return /podman/i.test(versionText) ? `${net}.1` : "127.0.0.11";
}

export class Stack {
  /// {work, project, net ("11.220.0"), bridgePort, canary, nightly}
  constructor(options) {
    Object.assign(this, options);
    this.files = ["-f", join(COMPOSE_DIR, "compose.yml")];
    if (this.canary) this.files.push("-f", join(COMPOSE_DIR, "canary.yml"));
    this.command = (process.env.E2E_COMPOSE_CMD ?? "docker compose").split(" ");
    this.engine = process.env.E2E_ENGINE ?? (this.command[0].startsWith("podman") ? "podman" : "docker");
    // A `docker` that is a wrapper for podman (some developer machines) says so in its version.
    this.engineVersion = spawnSync(this.engine, ["--version"], { encoding: "utf8" }).stdout ?? "";
  }

  get env() {
    return {
      ...process.env,
      E2E_WORK: this.work,
      E2E_SECRET_KEY: this.secretKey ?? "",
      E2E_BRIDGE_PORT: String(this.bridgePort),
      E2E_NET: this.net,
      // podman's `compose` wrapper announces its provider on every call otherwise.
      PODMAN_COMPOSE_WARNING_LOGS: "false",
    };
  }

  /// One compose command; throws unless it exits 0 (`check: false` returns instead).
  compose(args, { input, check = true, quiet = false } = {}) {
    // `down` also removes the nightly clients a previous nightly stack left.
    const profiles = this.nightly || args[0] === "down" ? ["--profile", "nightly"] : [];
    const run = spawnSync(this.command[0], [...this.command.slice(1), "-p", this.project, ...this.files, ...profiles, ...args], {
      env: this.env,
      input,
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
      stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
    });
    if (!quiet && run.stderr && run.status !== 0) process.stderr.write(run.stderr);
    if (check && run.status !== 0) throw new Error(`compose ${args.join(" ")} exited ${run.status}\n${run.stdout}\n${run.stderr}`);
    return { status: run.status, stdout: run.stdout ?? "", stderr: run.stderr ?? "" };
  }

  /// The running container of `service` (`all`: running or not), by the labels both compose tools set. `docker compose
  /// build` puts the project and service labels on the image too, so a container `docker run` starts from it (an
  /// `ops.firewall()` extra, labelled `e2e.extra`) carries them as well and is never the service's.
  container(service, { all = false } = {}) {
    const ids = (...filters) =>
      (spawnSync(this.engine, ["ps", all ? "-aq" : "-q", ...filters.flatMap((f) => ["--filter", f])], { encoding: "utf8" }).stdout ?? "")
        .trim().split("\n").filter(Boolean);
    const extras = new Set(ids("label=e2e.extra"));
    const id = ids(`label=com.docker.compose.project=${this.project}`, `label=com.docker.compose.service=${service}`).find((c) => !extras.has(c));
    expect(id, all ? `no container for ${service}` : `${service} is not running`);
    return id;
  }

  /// Stops `ids` within `seconds`, then removes them. Portable: `docker rm` has no -t (podman's has).
  remove(ids, seconds) {
    if (!ids.length) return;
    spawnSync(this.engine, ["stop", "-t", String(seconds), ...ids], { encoding: "utf8" });
    spawnSync(this.engine, ["rm", "-f", ...ids], { encoding: "utf8" });
  }

  /// A command in a running service's container: {status, stdout, stderr}. Straight to
  /// the engine (no compose wrapper, no TTY), so the output is only the command's.
  exec(service, argv, { input, check = false } = {}) {
    const container = this.container(service);
    let user = [];
    if (service.startsWith("firewall-")) {
      // Podman can lose a container's named-user lookup for `exec`. Resolve the
      // image's non-root account through numeric root once per container instead.
      this.firewallUidByContainer ??= new Map();
      if (!this.firewallUidByContainer.has(container)) {
        const account = spawnSync(this.engine, ["exec", "--user", "0", container, "getent", "passwd", "firewall"], { encoding: "utf8" });
        const uid = account.stdout?.trim().split(":")[2];
        expect(account.status === 0 && /^\d+$/.test(uid) && uid !== "0",
          `${service} image has no non-root firewall account: ${account.stderr ?? ""}`);
        this.firewallUidByContainer.set(container, uid);
      }
      user = ["--user", this.firewallUidByContainer.get(container)];
    }
    // All pinned package-client images run as root, but rootless exec can omit
    // HOME. Bundle scripts also enter here directly, outside h.client.
    const clientHome = service.startsWith("client-") ? ["--env", "HOME=/root"] : [];
    const run = spawnSync(this.engine, ["exec", ...user, ...clientHome, ...(input === undefined ? [] : ["-i"]), container, ...argv], {
      input,
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
    });
    const answer = { status: run.status, stdout: run.stdout ?? "", stderr: run.stderr ?? "" };
    if (check && run.status !== 0) throw new Error(`${service}: ${argv.join(" ")} exited ${run.status}\n${answer.stdout}\n${answer.stderr}`);
    return answer;
  }

  /// One SQL statement as the database owner; the rows as `psql -tA` prints them.
  sql(statement) {
    return this.exec("postgres", ["psql", "-U", "probation", "-d", "probation", "-v", "ON_ERROR_STOP=1", "-tAc", statement], {
      check: true,
    }).stdout.trim();
  }

  start(...services) {
    this.compose(["up", "-d", "--no-deps", ...services]);
  }

  stop(...services) {
    this.compose(["stop", ...services]);
  }

  restart(...services) {
    // Rootless Podman can drop a restarted container's DNS registration. A new
    // container keeps each service's named data volume and registers its name.
    // The recreated container's log starts empty: keep what the replaced one wrote, for `collect` (a failed scenario that
    // restarts a firewall is otherwise left with the log of its last incarnation only).
    this.retired ??= [];
    for (const service of services) this.retired.push([service, this.logs(service)]);
    this.compose(["up", "-d", "--force-recreate", "--no-deps", ...services]);
  }

  logs(service) {
    const run = this.compose(["logs", service], { check: false, quiet: true });
    return run.stdout + run.stderr;
  }

  get services() {
    return [
      ...CORE,
      ...(this.canary ? [] : ["fakes"]),
      "server",
      "firewall-1",
      "firewall-2",
      "firewall-standalone",
      ...CLIENTS,
      ...(this.nightly ? NIGHTLY_CLIENTS : []),
    ];
  }

  writeFiles() {
    mkdirSync(join(this.work, "producer"), { recursive: true });
    mkdirSync(join(this.work, "issuer"), { recursive: true });
    const caScript = join(ROOT, "tests/e2e/fixtures/make-ca.sh");
    const stamp = join(this.work, "ca", "fixture-source.sha256");
    const sourceHash = createHash("sha256").update(readFileSync(caScript)).digest("hex");
    const caPem = join(this.work, "ca", "ca.pem");
    const exists = existsSync(caPem);
    const stale = caFixtureStaleReason({
      exists,
      stamp: existsSync(stamp) ? readFileSync(stamp, "utf8").trim() : null,
      sourceHash,
      expiring: exists && [caPem, join(this.work, "tls", "cert.pem")].some((f) => certExpiresWithin(f, CA_MIN_REMAINING_SECONDS)),
    });
    if (stale) {
      const made = spawnSync("bash", [caScript, this.work], { stdio: "inherit" });
      expect(made.status === 0, "make-ca.sh failed");
      writeFileSync(stamp, `${sourceHash}\n`);
    }
    const gateway = `${this.net}.10`;
    writeFileSync(
      join(this.work, "gateway-nginx.conf"),
      readFileSync(join(COMPOSE_DIR, "gateway-nginx.conf"), "utf8")
        .replaceAll("E2E_RESOLVER", resolverFor({ versionText: this.engineVersion, net: this.net, override: process.env.E2E_RESOLVER })).replaceAll("E2E_SERVER", `${this.net}.12`),
    );
    writeFileSync(
      join(this.work, "server.toml"),
      readFileSync(join(COMPOSE_DIR, "server.toml"), "utf8").replaceAll("11.220.0.", `${this.net}.`),
    );
    // The gateway passes package TLS through so the firewall owns client-key proof.
    const sample = readFileSync(join(ROOT, "config.sample.toml"), "utf8").replace(
      /^listen = .*$/m,
      'listen = "0.0.0.0:8080"\ntls_cert_path = "/e2e/tls/cert.pem"\ntls_key_path = "/e2e/tls/key.pem"',
    );
    for (const [name, host] of [
      ["firewall-1", "fw1"],
      ["firewall-2", "fw2"],
    ]) {
      const config = `${sample.replace(/^public_url = .*$/m, `public_url = "https://${host}.e2e.test"`)}
sync_interval_seconds = ${SYNC_INTERVAL}

[management]
url = "https://sync.e2e.test"
token_file = "/e2e/firewall.token"
lookup_budget_per_second = 200
client_lookup_allowance_per_second = 100
trusted_proxies = ["${gateway}/32"]
`;
      writeFileSync(join(this.work, `${name}.toml`), config);
      if (!existsSync(join(this.work, `${name}.token`))) writeFileSync(join(this.work, `${name}.token`), "", { mode: 0o644 });
    }
    writeFileSync(
      join(this.work, "firewall-standalone.toml"),
      sample
        .replace(/^public_url = .*$/m, 'public_url = "https://fw-standalone.e2e.test"')
        .replace(/^blocklist_file = .*$/m, 'blocklist_file = "/e2e/producer/blocklist.json"'),
    );
    copyFileSync(join(ROOT, "blocklist.sample.json"), join(this.work, "producer", "blocklist.json"));
  }

  /// The two images (unless E2E_PREBUILT says CI built them already) and the clients.
  build() {
    const images = process.env.E2E_PREBUILT ? [] : ["server", "firewall-1"];
    this.compose(["build", ...images, ...CLIENTS, ...(this.nightly ? NIGHTLY_CLIENTS.filter((c) => c !== "client-bun") : [])]);
  }

  /// Brings the stack up from nothing and does the operator's one-time steps; leaves
  /// `this.operator` (signed in, with an authenticator) and `this.bootstrap`.
  /// Retries the whole bring-up ONLY when the container engine or the harness's own one-off step failed, never when the product did:
  /// podman-compose leaves a fixed address allocated after a `down` (IPAM, "already allocated"), a one-off container can lose its
  /// route (No route to host, netavark, aardvark), or the database of a one-off `migrate`/`admin bootstrap` step was too slow
  /// (`pool timed out`, a reset, "cannot connect": those steps are wrapped by `oneOff`, so the message says where it came from).
  /// ECONNREFUSED, "socket hang up", a readiness timeout or a failing health check come from the product starting badly and are
  /// NEVER retried, so a flaky start cannot be retried into a pass. Each retry is recorded in `this.upRetries` (run.mjs writes it into
  /// harness-events.json and the summary line). Each retry starts from a clean `down()`.
  async up(options = {}) {
    const engine = /IPAM|already allocated|No route to host|netavark|aardvark/i;
    const oneOffStep = /^harness one-off step [a-z ]+: .*(pool timed out|ECONNRESET|connection reset|cannot connect with PROBATION_SERVER_DATABASE_URL)/is;
    this.upRetries ??= [];
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.bringUp(options);
      } catch (err) {
        const message = String(err?.message ?? err);
        if (attempt >= 3 || !(engine.test(message) || oneOffStep.test(message))) throw err;
        const first = message.split("\n")[0];
        this.upRetries.push({ project: this.project, attempt, error: first });
        process.stderr.write(`e2e: stack up attempt ${attempt} failed on the container engine or a one-off step (${first}); cleaning and retrying\n`);
        this.down();
      }
    }
  }

  /// A harness one-off container step (`compose run`): a failure is labelled so `up()` can tell it from a product failure.
  oneOff(label, args) {
    try {
      return this.compose(args);
    } catch (err) {
      err.message = `harness one-off step ${label}: ${err.message}`;
      throw err;
    }
  }

  async bringUp({ build = true } = {}) {
    this.secretKey = randomBytes(32).toString("hex");
    this.retired = [];
    mkdirSync(this.work, { recursive: true });
    this.down();
    this.writeFiles();
    if (build) this.build();
    configure({ bridgePort: this.bridgePort, caFile: join(this.work, "ca", "ca.pem") });

    this.start(...CORE, ...(this.canary ? [] : ["fakes"]));
    await waitFor("postgres", () => this.exec("postgres", ["pg_isready", "-U", "probation"]).status === 0);
    this.oneOff("migrate", ["run", "--rm", "-T", "--no-deps", "server", "migrate"]);
    this.sql("CREATE ROLE probation_e2e LOGIN PASSWORD 'probation' IN ROLE probation_app");
    const bootstrap = this.oneOff("admin bootstrap", [
      "run", "--rm", "-T", "--no-deps", "server", "admin", "bootstrap",
      "--config", "/etc/probation-server/config.toml",
      "--email", OPERATOR_EMAIL, "--org", "Operators",
      "--firewall", "firewall-1", "--firewall-source", "0.0.0.0/0", "--firewall-source", "::/0",
    ]).stdout;
    writeFileSync(join(this.work, "bootstrap.out"), bootstrap);
    this.bootstrap = Object.fromEntries(
      bootstrap.split(/\r?\n/).filter((line) => /^[a-z_]+=/.test(line)).map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)]),
    );
    expect(this.bootstrap.firewall_token, `admin bootstrap printed no firewall_token:\n${bootstrap}`);
    writeFileSync(join(this.work, "firewall-1.token"), `${this.bootstrap.firewall_token}\n`);
    this.start("server", "firewall-1", "firewall-standalone", ...CLIENTS, ...(this.nightly ? NIGHTLY_CLIENTS : []));
    await waitFor("the portal", async () => (await request("https://portal.e2e.test/signin")).status === 200, { timeout: 120_000 });
    await this.firewallReady("fw1");
    await this.firewallReady("fw-standalone");

    // The operator's global admin: the printed link sets its password; a global admin
    // acts only with an authenticator (C24). It registers firewall-2 on the fleet page.
    const operator = { email: OPERATOR_EMAIL, password: randomBytes(18).toString("base64url"), portal: new Portal() };
    const link = new URL(this.bootstrap.set_password_link);
    let page = await operator.portal.get(link.pathname + link.search);
    page = await operator.portal.post("/reset/confirm", {
      csrf: hidden(page.body, "csrf"),
      token: link.searchParams.get("token"),
      new: operator.password,
      again: operator.password,
    });
    expect(page.body.includes("Your password is changed"), `set-password link: ${page.status}\n${page.body}`);
    page = await operator.portal.submit("/signin", "/signin", { email: operator.email, password: operator.password });
    expect(page.status === 303 && page.location === "/account", `operator sign-in: ${page.status} ${page.location}`);
    operator.auth = await enableTotp(operator.portal);
    await signInWithCode(operator);
    this.operator = operator;

    page = await operator.portal.submit("/fleet", "/fleet/register", { name: "firewall-2", sources: "0.0.0.0/0 ::/0" });
    writeFileSync(join(this.work, "firewall-2.token"), `${between(page.body, '<code id="new-token">', "</code>")}\n`);
    this.start("firewall-2");
    await this.firewallReady("fw2");
  }

  async firewallReady(host, timeout = 6 * SYNC_INTERVAL * 1000) {
    await waitFor(`${host} ready`, async () => (await request(`https://${host}.e2e.test/health/ready`, { timeout: 5000 })).status === 200, { timeout });
  }

  down() {
    // podman-compose's `down -v` leaves the anonymous volumes of image VOLUMEs (the
    // postgres data directory) behind; enough of them exhaust podman's locks.
    const ids = spawnSync(this.engine, ["ps", "-aq", "--filter", `label=com.docker.compose.project=${this.project}`], { encoding: "utf8" })
      .stdout?.trim().split("\n").filter(Boolean) ?? [];
    const inspected = ids.length ? spawnSync(this.engine, ["inspect", ...ids], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).stdout : "[]";
    const anonymous = JSON.parse(inspected || "[]").flatMap((c) => (c.Mounts ?? []).filter((m) => m.Type === "volume" && /^[0-9a-f]{64}$/.test(m.Name)).map((m) => m.Name));
    this.compose(["down", "-v"], { check: false, quiet: true });
    if (anonymous.length) spawnSync(this.engine, ["volume", "rm", "-f", ...anonymous], { encoding: "utf8" });
    // `down` can leave a container (a killed one-off `run`, a slow stop) and with it a fixed address, and the next
    // create then fails with an IPAM "already allocated" error. Remove what this project still owns, by label, and
    // its networks by name prefix, until the engine agrees nothing is left. Only this project's, never another's.
    for (let pass = 0; pass < 20; pass++) {
      const left = spawnSync(this.engine, ["ps", "-aq", "--filter", `label=com.docker.compose.project=${this.project}`], { encoding: "utf8" })
        .stdout?.trim().split("\n").filter(Boolean) ?? [];
      const nets = (spawnSync(this.engine, ["network", "ls", "--format", "{{.Name}}"], { encoding: "utf8" }).stdout ?? "")
        .split("\n").filter((name) => name.startsWith(`${this.project}_`));
      if (!left.length && !nets.length) break;
      this.remove(left, 0);
      if (nets.length) spawnSync(this.engine, ["network", "rm", "-f", ...nets], { encoding: "utf8" });
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
    }
    this.purgeStaleDns();
  }

  /// podman's aardvark-dns keeps one record file per network under $XDG_RUNTIME_DIR and keeps answering from it after the
  /// network is removed when the removal raced a container teardown. Subnets are reused, so a dead network's records
  /// are served next to a live network's: a service name then resolves to extra, dead addresses (a 5 s connect timeout
  /// before the live address answers, a client sent to another stack's container, "wrong version number" from a plain
  /// port). A file is removed only when ALL of these hold: its network name has the harness's own `probation-` project
  /// prefix or is a network of this stack's own configured project (`<project>_<net>`); the network is absent from `network ls` of this user's default storage AND of every other storage root this
  /// user's config enumerates (`--root` of this user's default graph root and of `podman info`'s graph root, and the network config directories of
  /// this user, of each of those roots and of /etc are also checked for a `<name>.json` definition); and the file was not modified in the last 10 minutes. A live network's file is never touched.
  purgeStaleDns() {
    if (this.engine !== "podman" || !process.env.XDG_RUNTIME_DIR) return;
    const dir = join(process.env.XDG_RUNTIME_DIR, "containers/networks/aardvark-dns");
    if (!existsSync(dir)) return;
    const names = (args) => (spawnSync(this.engine, [...args, "network", "ls", "--format", "{{.Name}}"], { encoding: "utf8" }).stdout ?? "").split("\n").filter(Boolean);
    const live = new Set(names([]));
    const home = process.env.HOME ?? "";
    const data = process.env.XDG_DATA_HOME ?? join(home, ".local/share");
    const config = process.env.XDG_CONFIG_HOME ?? join(home, ".config");
    const roots = new Set();
    const graphRoot = spawnSync(this.engine, ["info", "--format", "{{.Store.GraphRoot}}"], { encoding: "utf8" }).stdout?.trim();
    for (const root of [join(data, "containers/storage"), graphRoot]) if (root && existsSync(root)) roots.add(root);
    for (const root of roots) for (const name of names(["--root", root])) live.add(name);
    const defined = (network) => [join(config, "containers/networks"), ...[...roots].map((root) => join(root, "networks")), "/etc/containers/networks"].some((d) => existsSync(join(d, `${network}.json`)));
    // This stack's own project's networks (`<project>_<net>`, whatever the project is named: E2E_PROJECT=s30-x) and the harness's `probation-` ones.
    const ownNetwork = (network) => /^probation-[A-Za-z0-9_.-]+$/.test(network) || (/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(this.project ?? "") && network.startsWith(`${this.project}_`));
    for (const file of readdirSync(dir)) {
      const network = file.replace(/%int$/, "");
      if (file === "aardvark.pid" || live.has(network) || !ownNetwork(network) || defined(network)) continue;
      // The mtime is the last container add or remove on that network, so it is a guard (a network another session is creating now),
      // never the liveness test: a record changed in the last 10 minutes stays.
      if (Date.now() - statSync(join(dir, file)).mtimeMs < 600_000) continue;
      rmSync(join(dir, file), { force: true });
      (this.purgedDns ??= []).push(file);
    }
  }

  /// Every service's log, the fakes' request log and the mail sink's index, into `dir`.
  async collect(dir) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "ps.txt"), this.compose(["ps", "-a"], { check: false, quiet: true }).stdout);
    for (const service of this.services) writeFileSync(join(dir, `${service}.log`), this.logs(service));
    (this.retired ?? []).forEach(([service, text], n) => writeFileSync(join(dir, `${service}.replaced-${n}.log`), text));
    for (const [name, url] of [
      ["fakes-requests.json", "http://fakes.e2e.test:8080/log"],
      ["mail.json", "http://mail.e2e.test:8025/api/v1/messages?limit=500"],
    ]) {
      try {
        writeFileSync(join(dir, name), (await request(url, { timeout: 5000 })).body);
      } catch (err) {
        writeFileSync(join(dir, name), String(err));
      }
    }
  }
}

/// Turns the authenticator on for a signed-in portal session; its Authenticator.
export async function enableTotp(portal) {
  const page = await portal.submit("/account", "/account/totp/setup", {});
  const auth = new Authenticator(between(page.body, '<code id="totp-key">', "</code>"));
  const on = await portal.post("/account/totp/enable", { code: await auth.code(), csrf: hidden(page.body, "csrf") });
  expect(on.status === 303, `authenticator: ${on.status}\n${on.body}`);
  return auth;
}

/// Signs `who` ({portal, email, password, auth}) out and in again with a code.
export async function signInWithCode(who) {
  await who.portal.submit("/account", "/signout", {});
  let page = await who.portal.submit("/signin", "/signin", { email: who.email, password: who.password });
  expect(page.location === "/totp", `${who.email} is asked for a code: ${page.status} ${page.location}`);
  page = await who.portal.submit("/totp", "/totp", { code: await who.auth.code() });
  expect(page.status === 303, `code for ${who.email}: ${page.status}\n${page.body}`);
}
