# End-to-end tests

The exact release images (the root `Dockerfile` and `crates/probation-server/Dockerfile`)
run as a deployment would, against local fakes of the public services. The run is
offline and repeatable. The scenario catalogue is `docs/plans/e2e-coverage/00-inventory.md` §3.

## Run it

```sh
npm ci --prefix tests/e2e && npx --prefix tests/e2e playwright install chromium
node tests/e2e/harness/run.mjs --suite pr          # or nightly, release, release-native, release-cluster, canary, pbt, pbt-weekly
node tests/e2e/harness/run.mjs --only E2E-signup-to-install --skip-build --keep
node tests/e2e/harness/run.mjs --suite nightly --list
```

You need docker with compose, or podman with podman-compose (`docker compose` is the
default; set `E2E_COMPOSE_CMD=podman-compose` to call it directly), node 20 or later,
and openssl. `tests/e2e/signup_to_install.sh` runs the release witness alone.

| Variable | Default | |
|---|---|---|
| `E2E_WORK` | `target/e2e` | generated CA, configs and tokens. Keep it on disk, not under `/tmp`. |
| `E2E_OUT` | `$E2E_WORK/out` | `junit.xml` and `harness-events.json` (stack bring-up retries, resent requests, removed DNS records; `harness/run.mjs` `writeHarnessEvents`), plus `logs/<scenario>/` for each failure (`logs/setup/` when the bring-up fails): the log of every service in `Stack.services`, `ps.txt`, the fakes' request log, the mail index |
| `E2E_SKIP_BUILD` / `--skip-build` | | use the images already built |
| `E2E_PREBUILT` | | the two product images are built already (CI builds them with the Actions cache); build only the clients |
| `E2E_KEEP` / `--keep` | | leave the stack running afterwards |
| `E2E_BRIDGE_PORT` | `18128` | the one published port (see below) |
| `E2E_NET`, `E2E_PROJECT` | `11.220.0`, `probation-e2e` | the `e2e` subnet prefix and the compose project, for a second stack (see below) |
| `E2E_ENGINE` | `podman` when `E2E_COMPOSE_CMD` starts with `podman`, else `docker` | the engine CLI the harness calls directly |
| `E2E_RESOLVER` | `<net>.1` on podman, `127.0.0.11` on docker | the DNS server the gateway's nginx asks (`harness/stack.mjs` `resolverFor`) |
| `E2E_FIREWALL_IMAGE`, `E2E_SERVER_IMAGE` | `localhost/probation:e2e`, `localhost/probation-server:e2e` | the product images compose runs |

The switches (`E2E_SKIP_BUILD`, `E2E_PREBUILT`, `E2E_KEEP`) are on for any non-empty
value, `0` included. A second stack at the same time also needs its own `E2E_BRIDGE_PORT`
and `E2E_WORK`; the `private` network's subnet `10.77.0.0/24` is fixed in `compose.yml`
and not parameterised.

## The stack

`compose/compose.yml`:

| Service | What it is | Name on the network |
|---|---|---|
| `postgres` | Postgres 16 | `postgres` |
| `server` | management server and portal, plain HTTP | behind the gateway |
| `gateway` | nginx (`compose/gateway-nginx.conf`): terminates TLS for the portal and sync names and hands the real peer to the server over PROXY protocol; package TLS for `fw1`, `fw2` and `fw-standalone` is routed by SNI and passed through unchanged to the firewall, which terminates it | `portal.e2e.test`, `sync.e2e.test`, `fw1.e2e.test`, `fw2.e2e.test`, `fw-standalone.e2e.test`, on `e2e` and on `clients` |
| `firewall-1`, `firewall-2` | managed firewalls, sync interval 10 s | via the gateway |
| `firewall-standalone` | no `[management]`; producer file in `$E2E_WORK/producer/blocklist.json` | via the gateway |
| `fakes` | `fixtures/fakes/` (host map: `main.mjs` `hosts`): npm, a second npm registry, PyPI, RubyGems (`rubygems.org`: compact index, tuple indexes, quick gemspecs, real `.gem` archives, the paged `timeframe_versions` API), Go (`proxy.golang.org`: `@v/list`, `@latest`, `.info`, `.mod` and real module `.zip` files with case-encoded paths; `sum.golang.org`: the checksum database reads), Cargo (`index.crates.io`: `config.json` and the sparse index with `pubtime`; `static.crates.io`: real `.crate` archives; `crates.io`: publish, yank, owners and search), NuGet (`api.nuget.org`: service index, flat container, gzip registration with linked pages, vulnerability database, repository signatures; `azuresearch-usnc.nuget.org`: search and autocomplete; `www.nuget.org`: the publish endpoints, recording every write), Maven Central (`maven.mjs`: metadata, POM, JAR and sources with `Last-Modified`, checksum sidecars, plugin metadata, archetype catalog, a recording deploy endpoint), ConanCenter v2 (`conan.mjs`: the real files of `fixtures/conan`, uploads, revision ageing), OCI (`oci.mjs`: a Docker Hub with registry, token service and blob storage, `mcr.microsoft.com` foreign layers and `ghcr.io` as a second registry, serving the real images of `fixtures/oci`), certificate issuers with OCSP (`issuer.mjs`), a SIEM collector (`siem.mjs`), OSV, range API, OIDC IdP | `registry.npmjs.org`, `registry-b.e2e.test`, `pypi.org`, `files.pythonhosted.org`, `rubygems.org`, `index.crates.io`, `static.crates.io`, `crates.io`, `proxy.golang.org`, `sum.golang.org`, `api.nuget.org`, `azuresearch-usnc.nuget.org`, `www.nuget.org`, `repo.maven.apache.org`, `center2.conan.io`, `registry-1.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com`, `mcr.microsoft.com`, `ghcr.io`, `ocsp-a.e2e.test`, `ocsp-b.e2e.test`, `api.osv.dev`, `api.pwnedpasswords.com`, `accounts.google.com`, `idp.e2e.test`; on `private`: `private-registry.e2e.test`, `private-ocsp.e2e.test` (10.77.0.2); control API `http://fakes.e2e.test:8080` (endpoints listed at the top of `main.mjs`) |
| `mail` | mailpit, STARTTLS required | `mail.e2e.test` (SMTP 1025, API 8025) |
| `bridge` | `fixtures/bridge.mjs`, the host's CONNECT proxy into the network | `127.0.0.1:$E2E_BRIDGE_PORT` |
| `client-*` | pinned client containers (`sleep infinity`) on the `clients` network only; `client-ruby` is Ruby 3.3 with RubyGems 3.5 and Bundler 2.5; `client-cargo` is Rust with Cargo 1.96.0; `client-go` is Go 1.26.0; `client-nuget` is the .NET SDK 8.0.416 (NuGet 6.11); `client-twine` is twine 7.0.0; `client-maven` is Maven 3.9.16 on Java 21 with its plugins pre-seeded and checked against `maven-image-seed.sha256`; `client-conan` is Conan 2.21.0; `client-oci` is skopeo and jq; `client-native` (all pinned clients and the native-lane runtime, `NET_ADMIN`, `pypi.org` mapped to 10.254.77.1) is built and started only by `scenarios/publishing-native-linux.mjs` | |

How the stack stays offline and still tests the shipped binary (D1):

- Everything except the bridge is only on `internal` networks, so it has no route out: the
  services on `e2e`, the client containers on `clients` (which reach the firewalls and the
  portal through the gateway's aliases there), and `server`, `firewall-1` and `fakes` also
  on `private` (10.77.0.0/24). The bridge is on `e2e` (`.11`) and on `edge`. The gateway is
  `.10` and the server `.12` on `e2e`. The `e2e` subnet `11.220.0.0/24` is ordinary public unicast. The firewall's origin guard
  (`src/upstream/resolver.rs::is_public`) and the server's guard therefore accept it.
  It is not in any range the guard refuses: RFC 1918, 100.64/10, 198.18/15, the
  documentation ranges, 0/8, 240/4 and so on. It shadows nothing the stack needs, and
  nothing a CI host reaches: no service the stack or CI uses lives in 11.220.0.0/24.
- The fakes hold the real hostnames as network aliases. `fixtures/make-ca.sh` makes a CA
  and one certificate for every name, valid for 7 days. The harness keeps them in
  `$E2E_WORK/ca` and makes new ones only when `ca.pem` is missing or `make-ca.sh` changed
  (its SHA-256 is stamped in `ca/fixture-source.sha256`); expiry is not checked, so delete
  `$E2E_WORK/ca` when a kept work dir is older than 7 days. A new fake hostname goes into
  the compose aliases, the `names` of `make-ca.sh` and the `hosts` map of
  `fixtures/fakes/main.mjs`. Only the test stack trusts the CA:
  `SSL_CERT_FILE=/e2e/ca/ca.pem`. Both binaries verify TLS through rustls-native-certs,
  which honours `SSL_CERT_FILE` and `SSL_CERT_DIR`. So no system root is trusted either,
  and a request that leaked to the real internet would fail.
- The host reaches the stack only through the bridge. The harness's HTTP client and
  Chromium both tunnel through it. Every service then has the same name, port and
  certificate from the host as from inside. Chromium does not have the e2e CA, so its
  contexts are opened with `ignoreHTTPSErrors` and do not verify the certificate. The bridge opens tunnels only to addresses
  on `e2e`.

The canary suite adds `compose/canary.yml`. The fakes are not started. The server and
the firewalls also join the `edge` network and trust the system roots.

Clients (D2), in `compose/clients/`:

| Suite | Services |
|---|---|
| every suite (`CLIENTS` in `harness/stack.mjs`) | `client-npm` (npm 11.21.1 on Node 24), `client-pip` (pip 26.2.2 on Python 3.15), `client-uv` (uv 0.13.5), `client-twine`, `client-ruby`, `client-cargo`, `client-go`, `client-nuget`, `client-maven`, `client-conan`, `client-oci` |
| nightly, release | `client-npm10` (Node 22), `client-npm11` (the npm of Node 24), `client-js` (pnpm 12.15.0, yarn 1.22.22), `client-yarn-berry` (yarn 4.18.1), `client-bun` (bun 1.4.4, pulled, not built), `client-pip-previous` (pip 26.1.2), `client-poetry` (poetry 2.5.1) |

Each client trusts the e2e CA (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `PIP_CERT`,
`REQUESTS_CA_BUNDLE`).

## Stack start

`harness/stack.mjs` does what an operator does once: it migrates, creates the app role,
and runs `admin bootstrap` (firewall-1's token, the Operators org and its key, the
set-password link). The operator's global admin sets its password from that link and
turns on its authenticator. It registers firewall-2 on `/fleet`, and firewall-2 starts
with that token. Scenarios get the signed-in operator as `h.operator` (`portal`,
`email`, `password`, `auth`) and the bootstrap output as `h.bootstrap` (`key`,
`firewall_token`, `org`, ...).

Every `Portal` and every browser context is a separate person with an address of its
own in 10.200.0.0/16. The harness sends that address in `X-Forwarded-For`. The server
trusts the bridge (`.11`) and the gateway (`.10`) as proxies, as a real load balancer in
front of nginx is trusted. So its per-address limits (`MAIL_PER_IP`, the sign-in
throttle) count people, not the one host every harness request comes from. A
scenario that wants one address for several requests passes it:
`new h.Portal(undefined, "10.200.0.7")`.

Between scenarios the fakes go back to their seed state (not in the canary suite) and the
mail sink is emptied.
The database is not reset. Each scenario makes its own accounts, orgs, keys and package
names (`h.unique()`), so scenarios share one stack and run in any order. A scenario that
breaks the stack (outages, restore, upgrade, disk full) sets `stack: "own"` and gets a
fresh stack: new database, new bootstrap, new volumes.

## Add a scenario

One file per scenario in `scenarios/`:

```js
export const meta = {
  id: "E2E-002",
  title: "npm block, refuse and unblock on two firewalls",
  suites: ["pr", "nightly", "release"], // any of the suites run.mjs accepts (SUITES); [] runs only with --only
  // stack: "own",                       // only if it breaks the stack; such scenarios run last
  // clientHost: "native",               // refuses to run without --client-host native
  // native: { npm: 1, pip: 1 },         // required in a native run: the least calls per client
};

export default async function (h) {
  const admin = await h.signUp({ kind: "org" });
  await h.enableTotp(admin);
  const { key, npmrc } = await h.createKey(admin.portal);
  await h.editPolicy(admin.portal, { action: "add_block", ecosystem: "npm", name: "e2e-left", what: "version", version: "2.0.0" });
  await h.waitFor("the block reaches fw1", async () => (await h.request(`${h.firewalls.fw1}/npm/e2e-left/2.0.0`, { headers: { authorization: `Bearer ${key}` } })).status === 403, { timeout: 2 * h.syncInterval * 1000 });
  const run = h.npm("install e2e-left", { npmrc });
  h.expect(run.status === 0, run.stderr);
}
```

In managed mode the bootstrap organisation starts with no
release-age freeze and no OSV check (C125, the user's decision). A version published an
hour ago installs, and so does one OSV flags as `MAL-`. A scenario that needs a freeze or
OSV enforcement sets that policy first: the platform layer as `h.operator`, or the org's
own layer. The standalone firewall has `osv_mode = "enforce"` and the sample's 24-hour
cooldown from its config file.

A thrown error fails the scenario, and so does a gateway log line that shows nginx ran
out of connections (`harness/run.mjs`, checked after every scenario). Wait for a condition
with a deadline (`h.waitFor(what, check, {timeout = 60000, every = 500})`), never for a
fixed time. A scenario is never retried. The harness itself retries only a stack bring-up
that failed in the container engine (up to 3 times) and resends an idempotent request that
hit a stale kept-alive connection; both are counted in `harness-events.json`.

What `h` offers (`harness/helpers.mjs`):

| Helper | |
|---|---|
| `h.signUp({kind, email, password, org})` | sign-up, confirmation from the mail, sign-in, through the portal's forms (API steps). Gives `{email, password, org, portal}` |
| `h.enableTotp(who)` | turns the authenticator on and signs in again with a code; `who.auth.code()` gives fresh codes |
| `h.createKey(portal, name)` | `{key, npmrc, pipConf}` as the keys page shows them |
| `h.policyPath(portal)`, `h.editPolicy(portal, fields)` | the policy page and one form post (`action: add_block`, ...) |
| `h.editPolicy(portal, fields, path)` | `path` is optional |
| `h.activity(portal)` | the `/activity` rows, `[{at, key, ecosystem, package, result, rule, layer}]` |
| `h.decisions(service, since)` | the firewall's "request decided" log fields since a time |
| `h.browser()` | a Playwright Chromium context (D3) with the portal as `baseURL` and an address of its own; `h.browserSignUp(page, ...)`, `h.browserSignIn(page, ...)` and `h.browserCreateKey(page, name)` drive a page of it |
| `h.npm(args, {npmrc, client, packageJson, files})`, `h.pip(args, {pipConf, client, files})`, `h.client(service, script, {files, dir})` | a command in a client container, in a fresh directory; `{status, stdout, stderr}`. There are no per-tool helpers for the other families: scenarios call `h.client("client-ruby" \| "client-cargo" \| "client-go" \| "client-nuget" \| "client-maven" \| "client-conan" \| "client-oci" \| "client-uv" \| "client-twine" \| ..., script)`. `h.client` throws under `--client-host native` |
| `h.mail.latest(to, {timeout = 65000, subject})`, `h.mail.link(to, /path/)`, `h.mail.purge()` | mail from the sink |
| `h.fakes.publishNpm`, `publishNpmB`, `publishPypi`, `osvFlag`, `osvQueries`, `faults`, `requests`, `reset`, `leakPassword`, `oidcNext`, `oidcRotate` | set the fakes' state (`fault` modes: `fixtures/fakes/main.mjs` header, plus `json`, `redirect`, `oversize` and `omit-revision` in its fault handler). `osvFlag` answers 400 to an ecosystem not spelled as OSV spells it; `ids: []` clears a flag |
| `h.fakes.publishRubygems`, `publishCargo`, `cargoIndex`, `publishGo`, `goSumdb`, `publishNuGet`, `nugetVulnerability`, `publishMaven`, `mavenPlugin`, `publishConan`, `conanAge`, `publishOci`, `publishOciForeign`, `moveOci`, `ociSeen`, `ociTokens`, and `rubygemsWrites`, `cargoWrites`, `nugetWrites`, `mavenWrites`, `conanWrites`, `ociWrites` | the other families' fakes; `*Writes` read what a write reached |
| `h.fakes.issueEnterprise`, `revokeEnterprise`, `enterpriseStatusMode` | the enterprise certificate issuers and their OCSP answers |
| `h.request(url, {method, headers, body, timeout})` | any HTTP call into the stack, by its own names; `{status, headers, body, bytes, json()}` |
| `h.stack.sql(statement)`, `h.stack.exec(service, argv, {input, check})`, `h.backdate(table, column, interval, where)` | SQL as the owner, a command in a service; back-dating plus `h.restart("server")` drives the 30-day and 15-minute timers (D10) |
| `h.restart` (recreates the container), `h.stop`, `h.start`, `h.postgresDown`, `h.postgresUp`, `h.firewallReady("fw1")` | service control |
| `h.operator`, `h.operatorEmail`, `h.bootstrap`, `h.firewalls` (`fw1`, `fw2`, `standalone`), `h.portalUrl`, `h.syncInterval`, `h.suite`, `h.caFile`, `h.clientHost`, `h.unique()` | |
| `h.log`, `h.expect`, `h.waitFor`, `h.sleep`, `h.Portal`, `h.Authenticator`, `h.totp`, `h.close()` | |

Other harness modules scenarios import: `harness/people.mjs` (`Needs`, invitations and
membership steps), `harness/portal-steps.mjs`, `harness/issuer-setup.mjs` and
`harness/service-setup.mjs`.

The deployment and operations scenarios (E2E-005 to E2E-010), and several portal and
publishing scenarios, also use
`harness/ops.mjs` (`const o = ops(h)`): the engine itself (`o.inspect`, `o.state`,
`o.exits`, `o.logs`), one-off server commands (`o.server(["admin", ...])`), SQL as the
app role (`o.sqlAs`), a fresh database (`o.freshDatabase`), commands in the background
(`o.background`), the fleet page (`o.fleet`, `o.push`), the sync proxy failing
(`o.syncProxy(false)`), and firewall containers outside compose (`o.firewall({name,
config, token, image, volume, ...})`, removed by `o.removeExtras()`).
`o.needs("F8", ok, message)` records a check that waits for a known product fix and lets
the scenario go on; `o.settle()` fails it at the end. The log collector a firewall can
ship to is `https://fakes.e2e.test/siem`; its batches are at
`http://fakes.e2e.test:8080/siem/batches`. E2E-010 takes the previous release from
`E2E_PREV_FIREWALL_IMAGE` (and then `E2E_PREV_SERVER_IMAGE`), or builds both from
`E2E_PREV_REF` (default: the highest `v*` tag merged into HEAD, not on HEAD itself, so
the checkout needs its tags; the server image only when that ref has
`crates/probation-server/Dockerfile`);
`E2E_BUILD_CPUSET` pins that build to some CPUs.

The fakes' seed catalogue (`fixtures/fakes/npm.mjs`, `pypi.mjs`) is 200 days old or
older (npm `e2e-left` 2.0.0 is exactly 200 days old at each reset). The other families
each seed one 400-day-old package: RubyGems `e2e-seed` 1.0.0, Cargo `e2e-seed` 1.0.0, Go
`example.com/e2e/seed` v1.0.0, NuGet `e2e.seed` 1.0.0, Maven `org.e2e:seed` 1.0, Conan
`seed/1.0`; the OCI fake seeds `library/alpine:latest`.

- npm: `e2e-left` 1.0.0, 1.1.0 and 2.0.0; `e2e-right` 1.0.0, which depends on
  `e2e-left ^1.0.0`; `@e2e/scoped` 1.0.0 and 1.0.1; `e2e-many` 1.0.0 to 1.59.0.
- PyPI: `e2e-left` 1.0.0 and 1.1.0, and `Foo_Bar` 1.0.0, each as a wheel and an sdist.
- Publish a version "1 hour old" with
  `h.fakes.publishNpm({name, version, ageSeconds: 3600})`.
- The sdists name `flit_core` as their build backend, and the fakes do not serve it. An
  sdist-only install needs the backend published, or `--no-build-isolation` in an image
  that has it, or an sdist published with `publishPypi({..., backend: "intree"})`, which
  builds with no build requirement.

## Accessibility walk (D11)

`a11y/axe.mjs` is the A11Y-axe and keyboard walk of slices 5 to 7 (C84). Its nightly scenario
`scenarios/a11y-axe.mjs` runs on a stack of its own: it loads
`crates/probation-server/tests/seed.sql`, then walks each slice in Chromium through the
bridge, against the deployed portal behind the TLS gateway. It still runs by hand against
`cargo run -p probation-server -- serve --config crates/probation-server/tests/portal.toml`
with `PORTAL_URL`.

## Property-based tests

`harness/pbt.mjs` and `harness/pbt-forms.mjs` test the portal with
[fast-check](https://fast-check.dev) against the deployed stack. `harness/pbt-model.mjs`
is the model they check against: roles and visibility as `tenancy.rs` has them, and a
port of `crates/probation-policy`'s merge and edit check
(`node tests/e2e/harness/pbt-model.mjs` runs its self-check).

**PBT-model** (`fc.commands`, `fc.asyncModelRun`). Each run starts from a fixed cast
(`cast` in `pbt.mjs`): two organisations, a group, members (two org admins with an
authenticator), personal accounts and their keys, and a 6-hour platform freeze. Then random commands follow: sign-up with the confirmation mail, sign-in and
sign-out, the authenticator on and off, groups, invitations accepted or ignored, roles,
moving and removing members, leave requests approved or refused, keys and service keys
and their revocation, blocks (package, version, file), exceptions, freezes and switches,
the platform's freeze, OSV setting and switches (as the operator), the place
switcher, suspending and re-activating an organisation (as the operator), and deleting
and restoring a login. Each command is tried by a person whose role allows it or, a
third of the time, by anyone, so refusals are tested too. After every command:

- each person's places, keys, organisation pages and policy editor match the model, and
  another tenant's ids answer 404 and name nothing of it (C1);
- a member who is not an org admin gets no admin forms, and an org admin without a
  second factor is sent to set one up or sees the layer read-only (C24, C27);
- the audit log has exactly the command's rows, and a refusal writes none;
- every portal answer is below 500, carries the security headers (CSP with
  `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `no-store`) and shows no key
  after the answer that created it.

`CheckFirewall`, and the end of each run, ask fw1 or fw2 for a sample of keys what the
model's effective policy says: blocked, held, allowed, or 401 for a key that no longer
works, within one sync interval plus 5 s. The sample includes npm and PyPI versions flagged
`MAL-*` by the fake OSV service, under randomly edited On, Log only and Off settings.
axe checks a sample of the pages the run reached.

Mail: a link is opened from the server's sealed outbox row with the stack's generated
secret key as soon as it is queued, and at the
end every one of them must have reached the SMTP sink. The outbox job sends every 30 s,
too slow to wait for in each command. `E2E_PBT_MAIL=sink` waits in the sink instead.

**PBT-forms** puts random strings into one field of one form at a time, including the
fleet's retirement confirmation: unicode with confusables, zero-width
and bidi characters, HTML and script fragments, very long, empty and whitespace values,
SQL-ish text, malformed emails, CIDR ranges and versions. The value is refused with a
message and nothing changes, or it is stored and shown escaped (checked in the page and
in Chromium's DOM). Without its CSRF token, or with another session's, every form
answers 403 and writes nothing. Fleet settings push and rollout controls get the CSRF
check; E2E-007 exercises their valid state transitions.

A failure is shrunk to a minimal case, except in `pr`, where shrinking is off and the run
ends at the first failure. The JUnit failure message is the first line, "PBT failure,
seed N path P after K shrinks: ..."; the command sequence follows in the failure body.
PBT-forms reports "minimal case: form = value" instead and has no replay. Replay a
PBT-model failure:

```sh
E2E_PBT_SEED=… E2E_PBT_PATH=… E2E_PBT_REPLAY='…' node tests/e2e/harness/run.mjs --only PBT-model --suite pbt
```

| Variable | `pr` (PBT-smoke) | `pbt` | `pbt-weekly` | |
|---|---|---|---|---|
| `E2E_PBT_RUNS` | 1 | 20 | 100 | command sequences |
| `E2E_PBT_COMMANDS` | 8 | 25 | 40 | the longest sequence |
| `E2E_PBT_TIME_LIMIT` | 90 | 660 | 6000 | seconds for runs and shrinking |
| `E2E_PBT_MAX_SHRINKS` | 0 | 40 | 200 | |
| `E2E_PBT_FIREWALL_SAMPLE` | 1 | 3 | 4 | key and version pairs per firewall check |
| `E2E_PBT_AXE_SAMPLE` | 1 | 1 | 2 | pages per run |
| `E2E_PBT_FORM_RUNS` | 40 | 400 | 4000 | values PBT-forms tries |
| `E2E_PBT_DOM_SAMPLE` | 2 | 10 | 40 | stored HTML values checked in Chromium |
| `E2E_PBT_SEED` | 20261054 | random | random | |

Also `E2E_PBT_PATH`, `E2E_PBT_REPLAY`, `E2E_PBT_PEOPLE` (8), `E2E_PBT_MAIL` and
`E2E_PBT_VERBOSE=1` (every command and its answer). Another suite (for example
`--only PBT-model --suite nightly`) uses the `pbt` values. A check that waits on a known
product fix is logged as "EXPECTED FAILURE, needs <tag>" and fails the scenario at its
end, as `Needs` does.
A product defect a run finds becomes a fixed sequence in `scenarios/pbt-regressions.mjs`.

## Native client host and the cluster probe (slice 29)

`--client-host native` runs the pinned package clients (`native/pins.json`) on the host
instead of in the client containers; `h.npm`/`h.pip` switch in `harness/helpers.mjs` to
the native implementation of `harness/client-host.mjs` (`h.clientHost`) and reach the
stack through the bridge's CONNECT proxy (`E2E_BRIDGE_HOST`, default 127.0.0.1, port
`E2E_BRIDGE_PORT`) with the e2e CA at `h.caFile`. Each call gets its own HOME and
USERPROFILE, an empty `NO_PROXY` and a 300 s timeout; native pip runs `NATIVE_PYTHON`
(default `python`). It needs `NATIVE_PLATFORM` equal to the host's
`<platform>-<arch>` and one of the pinned runners (`linux-x64`, `darwin-arm64`,
`win32-x64`), and exactly the pinned tools; anything else exits 1 before a container
exists (not checked under `--list`). It never skips and never falls back to
containers: a scenario that declares `clientHost: "native"` refuses to run without the flag,
a scenario without `meta.native` refuses to run with it, and the run fails unless every
selected scenario ran and used each declared client (`meta.native = {npm: n, pip: n}`) at
least n times; `h.client` (a client container) throws under the flag, scenarios without `meta.native`
are rejected when the run is selected, and each JUnit testcase carries `client-host` (`native` or `container`) and `<tool>-calls`
properties. `node tests/e2e/native/client-host.test.mjs` checks these rules (it is in the native
test list, `native/expected-asserts.json`, run by `native/run_tests.py`).

`E2E_BRIDGE_BIND=<address>` (default `127.0.0.1`) publishes the bridge on another address,
and `E2E_BRIDGE_HOST` points the native clients at it. That is only half of a native runner
on another machine than the stack: `run.mjs` always starts the stack on its own host, the
harness's own HTTP client always uses `127.0.0.1` (`harness/net.mjs` `configure`), and
`h.caFile` is the local work dir. No workflow sets either variable. The bridge only tunnels
to the e2e network, but a non-loopback bind exposes that tunnel to the network segment:
bind a private interface only.

- `E2E-service-native-smoke`: native npm and pip install through the shared service with no
  login, and a blocklisted npm package is refused with the service's 403 and a blocklisted PyPI package shows no versions. `--client-host native --only E2E-service-native-smoke`.
- `E2E-service-cluster-probe`: the pinned containerd (unprivileged, content store only, state
  under `$E2E_WORK`) pulls `docker.io/library/alpine:latest` with the service as hosts.toml
  `server`; a recording proxy proves what it contacted, including with the service paused,
  and a control without `server` proves the recorder sees a fallback. It fails if
  `containerd`/`ctr` are absent. Findings: `evidence/spike-native-cluster.md`.

## One cluster endpoint (slice 26)

`E2E-service-cluster` (`--only E2E-service-cluster`, own stack, in the `release-cluster` suite only: it needs the pinned `containerd`, `ctr` and `crictl` on the host, podman
and root-less network namespaces, none of which the hosted jobs of the shared suites provide; `.github/workflows/cluster.yml` runs it with
containerd 2.2.0 installed) runs the shared service with a real policy server and TWO fake registries (the Docker Hub and `ghcr.io`, each
with repositories of its own), and the pinned containerd 2.2.0 as the node's runtime, configured by the SHIPPED
`deploy/kubernetes/node/install-node.sh` (per-registry routes, the `imports` line, the CA pin) and checked by `verify-node.sh` against the
real runtime's effective configuration. A recording proxy sees every connection the runtime makes: anything but the service is a
direct-origin attempt and fails the scenario. Steps: the shipped pod spec started by `podman kube play` (`fixtures/kube-play/render.py`
lists its test-only changes; the port is bound to loopback), fresh tag and digest allow and deny with the origin healthy, two registries
with a same-named repository that never cross (per-registry routes and the `?ns=` layout), an unserved registry refused, a credentialed
pull, a legacy `certs.d` layout reproduced and refused, CA pinning against a second CA (`pin_legacy`), a tag judged by the digest it
names now, the cached boundary, the service image preloaded by digest, `crictl pull` through the CRI plugin's image service of a second containerd (mapped and unmapped registries, credentials), main containerd configs of version 2 and 3 dumped before and after the installer, the CA pin proved with a populated system-style certificate directory, service down, the control layout without `server`, an unapproved
peer refused with `NETWORK_NOT_ALLOWED` and the same host admitted through a source-rewriting hop, and the rules of
`deploy/kubernetes/node/install-firewall.sh` loaded into a throwaway network namespace (`fixtures/node-egress`, its base image pinned by
digest). `tests/e2e/cluster/run-kind-lane.sh` is the kind and CRI lane, run by cluster.yml's `kind` and `cri-node` jobs on hosted runners (evidence/slice-31.md: first on run 45977663713 on 7e75aec, kind calico 25/25, cri-node 6/6). Added since, and run on hosted runners by Cluster run 46205511097 on 30c5458 (kind calico 38/0, kind cilium 45/0, cri-node 29/0; evidence/slice-31.md "Final hosted results on 30c5458"): the `kind cilium` leg, the kubelet's own pull with no fallback, a pod of a preloaded image, the kubelet's pull-secret matching against a private registry, the same pull THROUGH the Probation endpoint (`tests/e2e/cluster/policy-server.mjs` brings up the harness's policy server next to kind: an organisation whose registry targets the private registry, and a service key; `tests/e2e/cluster/registry-lib.sh`), and the propagation of nftables.service (restart, reload, stop) to the firewall unit. What none of this shows (no Kubernetes here)
is listed in `docs/plans/package-firewall-mvp-lf/evidence/slice-26.md`. Static checks that run anywhere:
`python3 tests/e2e/native/check_kubernetes.py [--deployable]` and the native test list.

## Native service lifecycle (slice 25)

`E2E-service-native` (only with `--client-host native`) installs the REAL `probation` binary as a service under the host's own service
manager with `scripts/install-service.sh` or `install-service.ps1`, exercises install, permissions, start, second owner, stop (it must
stay stopped past the restart delay), restart on the same state, crash restart, the supervisor's reaction to exit 75, upgrade and
uninstall (`native/service-lifecycle.mjs`), then runs the pinned native npm and pip through the shared service. `PROBATION_BIN` names the
built binary (default `target/debug/probation`); `E2E_SERVICE_SCOPE=system|user` picks the scope (default: system as root or on Windows, else
user); `E2E_SERVICE_DIRS=system` uses the platform's own locations (a disposable runner VM) instead of directories under the work dir. A
developer host runs it with `systemd --user` under a unique unit name that is removed afterwards (on Windows the service is always named
`Probation`). The scenario's port is `18000 + pid % 1000`. The macOS and Windows runner lanes run
`node tests/e2e/native/service-lifecycle-run.mjs` (no container stack, no npm or pip; port `E2E_SERVICE_PORT`, default 18080): they install
the attested release package named by `E2E_SERVICE_PACKAGE`, checked against `E2E_SERVICE_SIGNER_WORKFLOW` and `E2E_SERVICE_SOURCE_DIGEST`
(40 hex digits), instead of `PROBATION_BIN`. `.github/workflows/native-service.yml` holds the CI jobs; its Linux job runs
`--only E2E-service-native --client-host native`. The installers' own checks (staging directory, ACLs, the Windows bin-directory fallback)
are pinned by `native/install-service-ps1.test.mjs` and `native/service-lifecycle.test.mjs` in the native test list.

## The native publishing lane's registry address

`E2E-publishing-native-linux` and the `native-clients` job ("native <platform>") of `native-clients.yml` (`native/publishing.mjs`) run the
Node registry fakes next to the real `probation` binary. The service refuses a registry target in 127.0.0.0/8 whatever private CIDR the
registry names (LS-F9, an absolute denylist), so the fakes listen on a private lane address, `10.254.77.1` (`NATIVE_LANE_ADDR`), that
`native/stack.mjs` assigns to the loopback INTERFACE when it cannot already be bound (`ip addr add ... dev lo` on Linux, needing root or
`sudo -n`, in the container `CAP_NET_ADMIN`; `ifconfig lo0 alias` on macOS; `netsh` on the loopback pseudo-interface on Windows). The macOS and
Windows lanes have passed on hosted runners (`docs/plans/package-firewall-mvp-lf-v2/evidence/slice-31.md`). Setting `NATIVE_LANE_ADDR` to an
existing local non-loopback address skips the assignment. Each registry is approved as one exact /32 of that address; the address is an IP SAN
of the run's certificate (`fixtures/make-ca.sh` reads `NATIVE_LANE_ADDR`), and `pypi.org` is mapped to it: in the container by `extra_hosts`,
on a host in the system hosts file, which is written only in CI (`GITHUB_ACTIONS`) or with `NATIVE_E2E_MAP_HOSTS=1`; otherwise the run fails unless `pypi.org` already
resolves to the lane address.
Nothing leaves the machine. It must not lie in a subnet the compose stack uses: the `e2e` network (`${E2E_NET}.0/24`, default
`11.220.0.0/24`) and `private` (`10.77.0.0/24`).

## The native publishing remote lane (`E2E-publishing-native-remote`)

The native jobs of `native-clients.yml` also reach the REAL Linux policy server. Its `real-server` job starts
`run.mjs --only E2E-publishing-native-remote` (suites `[]`, own stack, so only by id): the real stack, with only the policy snapshot exposed
to the internet through a pinned cloudflared (`native/tunnel.json`: 2026.10.7 `cloudflared-linux-amd64` and its sha256;
`native/cloudflared.mjs fetch` downloads it from the fixed URL, follows redirects only to github.com or `*.githubusercontent.com`, checks the
digest before the file is named or made executable, and writes `CLOUDFLARED` to `$GITHUB_ENV`).

| Variable | Default | |
|---|---|---|
| `E2E_REMOTE_DIR` | required | `handshake.json` (mode 0600), `release`, `result.json`, `cloudflared.pid` |
| `CLOUDFLARED` | | the verified cloudflared binary |
| `NATIVE_REMOTE_EXPECT` | `linux-x64,darwin-arm64,win32-x64` | the job labels that must have reached the server |
| `NATIVE_REMOTE_DEADLINE_S` | 3600 | the hard deadline of the whole wait |
| `E2E_TUNNEL=stub` | | no tunnel: the proxy's own http address stands in (local checks only) |
| `CLOUDFLARE_TUNNEL_TOKEN` (secret), `NATIVE_TUNNEL_HOSTNAME` (variable) | unset: a quick tunnel | both set: the named tunnel (D33); one alone, or `NATIVE_TUNNEL_HOSTNAME` not a bare lowercase DNS name, fails before the stack is built |

- Snapshot proxy (`native/snapshot-proxy.mjs`): listens on 127.0.0.1 (a random port for a quick tunnel, 8787 for a named one) and serves only
  `GET /api/v1/policy/snapshot` (else 404). It accepts the run's throwaway key or a listed label's job key, compared in constant time (else
  401), and forwards only the throwaway key upstream (an upstream error is 502). Unauthenticated requests are logged up to 10,000, then counted.
- Quick tunnel: `cloudflared tunnel --url http://127.0.0.1:<port>`, 90 s per launch, retried only on exit 1 with "quick tunnel provisioning
  failed with status 429" (waits 20, 40, 80, 160, 300, 300, 300 s).
- Named tunnel: `takeNamedTunnel()` reads the token once and deletes `CLOUDFLARE_TUNNEL_TOKEN` from the harness environment before the stack
  starts, so no child inherits it; cloudflared gets it only as `TUNNEL_TOKEN`, never in argv, and it is shown as `***` in the output tail. It is
  ready on "Registered tunnel connection" at `https://<hostname>`, with no 429 retry. The tunnel's only route in the Cloudflare dashboard must be
  `<hostname>` to `http://localhost:8787` plus the catch-all 404; nothing in this repository checks the routes. Named-tunnel runs share the
  concurrency group `native-real-server-tunnel` and queue, never cancel. Only the `real-server` job holds the secret; `release.yml` passes it
  by name, never `inherit`.
- Each launch keeps one output tail per stream (the last 41 lines, at most 8 KiB each).
- Rendezvous (`native/rendezvous.mjs`), through run artifacts `native-handshake-<attempt>` and `native-done-<label>-<attempt>`: the native
  job's key is `prb_` + the first 32 characters of HMAC-SHA256(throwaway key, label). A handshake is refused unless its URL is exactly
  `https://<NATIVE_TUNNEL_HOSTNAME>` (named) or matches `https://<name>.trycloudflare.com` (quick) and its key matches `prb_` + 32
  alphanumerics. Commands: `client-wait` (50 min, writes `service.key` and `probe.key`), `client-probe` (needs `NATIVE_PROBE_KEY_FILE`),
  `done`, `server-wait-ready` (fails when the harness process dies), `server-ensure-handshake` (writes a failed handshake so native jobs fail
  fast), `server-wait-done`, `server-release` (requires `result.json` with `ok`), `server-teardown`.
- The scenario passes only if `remoteSnapshotFindings` (`native/assertions.mjs`) finds the server job's own `linux-server` probe served,
  a labelled probe from each expected label from a `Cf-Connecting-Ip` other than the server's, and an unlabelled request with each label's
  job key from outside the server job (the native `probation` itself).
- Locally: `E2E_TUNNEL=stub`, and `node tests/e2e/native/remote-sim.mjs <dir> [labels] [--skip-label X] [--no-native-request]` plays the
  native jobs and writes `release`.

`native-clients.yml` runs on `workflow_dispatch` and from `release.yml`'s `native` job, which the `release` job
needs. Its jobs: `native-clients` (matrix `linux-x64`, `darwin-arm64`, `win32-x64`, 100 min), `linux-managed` (120 min; the container
harness for E2E-service-policy, E2E-publishing-npm-read, E2E-publishing-npm-actions, E2E-publishing-python-service,
E2E-publishing-full-matrix and E2E-publishing-native-linux) and `real-server` (120 min). `native/check_workflow.py` pins the workflow's
shape (concurrency, waits, the secret hand-off, `takeNamedTunnel`), with its tests in `native/check_workflow.test.py`.

## Host network checks

Before every browser launch or context, `settleHostNetwork` (`harness/stack.mjs`) waits up to 10 s until `ip -6 addr show tentative
-dadfailed` is empty, and otherwise throws "harness setup: host network did not settle"; without a working `ip` it returns at once. Each
wait is recorded as `hostNetworkSettles` in `harness-events.json`. A browser `ERR_NETWORK_CHANGED` writes `logs/<scenario>/ip-addr.txt`.
`node --test tests/e2e/harness/*.test.mjs` (run by `rust.yml`) covers these and the gateway-log check.

## Suites

| Suite | When | Clients | Blocks |
|---|---|---|---|
| `pr` | every pull request (`.github/workflows/e2e.yml`, 20 min) | PR clients | the merge |
| `nightly` | no CI job of its own: every scenario of it is in `release`; run it locally | all | nothing |
| `canary` | on release (`release.yml` job `e2e-extra`) and by hand, live registries (30 min) | PR clients | the release |
| `release` | on a tag (`release.yml` job `e2e`, 180 min), before anything is published | all | the release and the image push (D7) |
| `release-native` | the native service lifecycle and the pinned native clients, with `--client-host native`. No workflow runs the whole suite: `native-service.yml` runs `E2E-service-native` by id on Linux and the lifecycle alone (`service-lifecycle-run.mjs`) on macOS and Windows; `E2E-service-native-smoke` runs only by hand | native | the release (through `native-service`) |
| (`native-clients.yml`) | by hand and from `release.yml` job `native`; see the remote lane above | native and container | the release |
| `release-cluster` | the shared service behind a pinned containerd node (`cluster.yml` job `e2e-service-cluster`; needs `containerd`, `ctr` and `crictl` on the host) | container runtime | the release, through `release.yml` job `cluster` |
| `pbt` | by hand, a job and stacks of its own (30 min) | PR clients | nothing |
| `pbt-weekly` | on release (`release.yml` job `e2e-extra`) and by hand: the larger budget of `pbt` (150 min) | PR clients | the release |
| (`cluster.yml`) | on release (`release.yml` job `cluster`), by hand, and on a pull request that touches its paths | its own lanes | the release |

### Image builds in CI

Both Dockerfiles build in stages through cargo-chef. One layer holds the compiled
dependencies, and only a change to `Cargo.toml`, `Cargo.lock` or `rust-toolchain.toml`
invalidates it. A second
layer compiles this workspace's own crates. The runtime stage is unchanged. `e2e.yml`
builds both images with buildx and the GitHub Actions cache (`mode=max`, one scope per
image), then runs the harness with `E2E_PREBUILT=1`. The release gate builds without a
cache, so nothing a branch wrote into the cache can reach a published image: its
`build-images` job runs a plain `docker build` and records each image ID
(`sha256:<64 hex>`), the `e2e` job loads the images by artifact id and checks the IDs
before and after the suite, and the `images` job pushes by those recorded IDs.

Measured locally with 16 cores (`podman build --no-cache`):

| Image | Cold | Dependencies cached | CPU time, cold |
|---|---|---|---|
| firewall | 2 min 32 s (dependencies 1 min 23 s) | 12 s of compiling | 11 min 54 s user |
| server | 2 min 10 s (dependencies 49 s) | 20 s of compiling | 7 min 3 s user |

Estimate for the PR suite on a hosted 4-vCPU runner:
- setup: 1 to 1.5 min (checkout, `npm ci`, Chromium with its system dependencies);
- images, dependencies cached: 3 to 5 min, mostly restoring the cache;
- images, cold (a lock change, or the first run): 8 to 10 min;
- pulls and client images: about 2 min;
- stack start: under 1 min;
- E2E-signup-to-install: under 1 min.

That leaves 10 to 12 min for the other PR scenarios on a warm cache, and 6 to 8 min on a
cold one.


- `E2E-rubygems`: Bundler and `gem` through firewall-1 under a 7-day freeze (old version locked and installed, exact pin of the young one fails, a never-indexed gem installs through the dated legacy index, young platform builds withheld), OSV on RubyGems, a mixed-case gem (index case-insensitive, files case-exact, a lowercase block hides every spelling) and `gem push` through a managed firewall. `node tests/e2e/harness/run.mjs --only E2E-rubygems`. The fake's own builders are checked by `native/rubygems-fake.test.mjs`.
- `E2E-cargo`: Cargo 1.96 through firewall-1 under a 7-day freeze (the old version locks, downloads, verifies and builds; the exact pin of the young one fails and its archive is HELD), the rewritten `config.json` (`dl`, `api`, `auth-required`) and the `Cargo login_url` 401 challenge without a token, a yanked line served byte for byte with a matching `If-None-Match` answered 304, OSV on `crates.io`, and a mixed-case crate (index at the lower-case path, archive only under the exact spelling, a lower-case hyphenated block hides it). `node tests/e2e/harness/run.mjs --only E2E-cargo`. The fake's builders are checked by `native/cargo-fake.test.mjs`.
- `E2E-go`: Go 1.26 through firewall-1 under a 7-day freeze with one protected GOPROXY (the old version is taken by `go get @latest`, listed and built; the exact pin of the young one fails and its `.info`, `.mod` and `.zip` are all HELD; pseudo-versions are judged by their own `.info`; an OSV `Go` match is hidden from the list), a module with capitals in its path and in a prerelease (`!`-escaped on the wire: the list names the real spellings, another spelling is 404, a block written with the decoded name refuses it), a version with no `Time` waiting on first-seen, the checksum database route (`supported`, `lookup`, tiles forwarded to sum.golang.org with no credential, another database 404) and the write verbs refused with nothing reaching the proxy.
- `E2E-nuget`: the .NET SDK 8.0.416 through firewall-1 under a 7-day freeze with one protected source (a floating restore takes the old version, the exact pin of the young one fails and its `.nupkg`, `.nuspec`, readme and icon are all HELD; `dotnet list package --outdated` never offers the held version; registration filtered with every URL a route of the firewall and a 130-version package whose linked pages are all there; a version registration does not name, or lists as unlisted, waits on first-seen; an OSV `NuGet` match is hidden; a package with capitals in its id and prerelease label has one lower-case identity and a block written with capitals hides it; search and autocomplete show only allowed versions; `dotnet list package --vulnerable` reads the vulnerability database through the firewall; the repository signature index points at the firewall; every write verb is refused and nothing reaches `www.nuget.org`). `node tests/e2e/harness/run.mjs --only E2E-nuget`. The fake's builders are checked by `native/nuget-fake.test.mjs`.
- `E2E-publishing-nuget-service`: `dotnet pack` and `dotnet nuget push` (the package and its symbol package), `dotnet nuget delete` and a relist through the shared service: the caller's own `X-NuGet-ApiKey` reaches the publish endpoint the registry's service index names (api.nuget.org to www.nuget.org), the service key never does, a write without a credential is 401 before any upstream request, the registry's 403 is passed on, an unknown registry is 404, and a restore through the same service works. `node tests/e2e/harness/run.mjs --only E2E-publishing-nuget-service` (stack `own`, release suite).
- `E2E-conan`: Conan 2.21.0 through firewall-1 under a 7-day freeze with one remote (`conan remote login` with the key): a version range takes the old recipe, the exact pin of the young one fails and its files are HELD, a new Debug binary of the old recipe is held by its own age while the old Release binary installs, the revision lists, the search and the binary search show only what passes, a MAL version (ecosystem `ConanCenter`) and a blocked package are refused, and every write verb is refused with nothing reaching the remote. The files are the real ones of a real client (`fixtures/conan`).
- `E2E-publishing-conan-service`: `conan remote login`, `conan create` and `conan upload` through the shared service: the login is the registry's own, every file of the recipe and the package is forwarded with the caller's own token only, a write with no credential is answered with a Bearer challenge before any upstream request, the registry's 403 is the caller's answer, and an install of what was uploaded goes through the same service.
- `E2E-oci`: skopeo (containers/image) through firewall-1 against the fake Docker Hub (registry, token service and storage host, with the REAL tiny images of fixtures/oci): the registry challenge names the firewall's own token endpoint, a young digest is HELD with only its manifest asked of the hub, a shorter freeze releases it and the image is copied exactly (manifest digest, layer and config) with the blob's 307 followed to the storage host without a credential, the hub saw only the firewall's own anonymous token and never the key, a block on a repository and on a tag is refused before the hub is asked, the tag list omits the blocked tag, every write verb is no route, activity shows the refusal.
- `E2E-publishing-oci-service`: `skopeo copy` (a push) and a pull through the shared service: a write with no credential is challenged with this firewall's token endpoint before any upstream request, the owner's Basic credential is exchanged at the registry's allowed realm for the push scope, the blob upload and the manifest are forwarded with the caller's own token only and every Location comes back in the firewall's namespace, the depositor's existence check is not held and a stranger's read is, the service key never reaches the registry, an unknown registry makes no upstream call.
