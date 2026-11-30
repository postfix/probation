// S6: base images by digest, Python tools by exact version and hash.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
// NATIVE_CLIENTS_DIR lets crlf.test.py point this at CRLF copies.
const dir = process.env.NATIVE_CLIENTS_DIR ? `${process.env.NATIVE_CLIENTS_DIR}/` : new URL("../compose/clients/", import.meta.url).href;
const load = (name) => readFileSync(process.env.NATIVE_CLIENTS_DIR ? `${dir}${name}` : new URL(name, dir), "utf8").replace(/\r\n/g, "\n"); // a Windows checkout may be CRLF
const digest = /@sha256:[0-9a-f]{64}$/;
const files = readdirSync(process.env.NATIVE_CLIENTS_DIR ?? new URL(dir)).filter((f) => f.endsWith(".Dockerfile"));
assert.ok(files.length >= (process.env.NATIVE_CLIENTS_DIR ? 1 : 10), // crlf.test.py copies only native.Dockerfile
  `the client Dockerfiles are found: ${files.join(" ")}`);
for (const file of files) { // every FROM: scratch, an earlier stage, or an image pinned by digest (directly or via its ARG default)
  const text = load(file), args = new Map(), stages = new Set();
  for (const m of text.matchAll(/^ARG (\w+)=(\S+)$/gm)) args.set(m[1], m[2]);
  const froms = [...text.matchAll(/^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/gim)];
  assert.ok(froms.length > 0, `${file} has a FROM`);
  for (const [, ref, stage] of froms) {
    const image = ref.replace(/^\$\{(\w+)\}$/, (_, name) => args.get(name) ?? ref);
    assert.ok(image === "scratch" || stages.has(image) || digest.test(image), `${file}: FROM ${ref} (${image}) is pinned by digest`);
    if (stage) stages.add(stage);
  }
}
// Every Dockerfile and Containerfile in the repository (files git ignores, target dirs and node_modules skipped): each FROM is scratch, an earlier
// stage, an image the project builds (an ARG default under localhost/), or pinned by digest. A FROM ${VAR} resolves to its ARG default.
if (!process.env.NATIVE_CLIENTS_DIR) {
  const root = new URL("../../../", import.meta.url);
  // tracked and not-yet-committed files, so ignored target dirs, node_modules and scratch copies are never scanned
  const found = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: root, encoding: "utf8", maxBuffer: 1 << 28 })
    .split("\0").filter((f) => f && existsSync(new URL(f, root)) && /(^|\/)(Containerfile|Dockerfile|[^/]+\.Dockerfile)$/.test(f) && !/(^|\/)(target|node_modules)\//.test(f));
  // [file, reason]: Dockerfiles exempt from the scan. None today; add one only with its reason.
  const exemptFiles = [];
  assert.ok(found.length >= 15, `the repository's Dockerfiles are found: ${found.length}`);
  assert.ok(found.includes("Dockerfile") && found.includes("crates/probation-server/Dockerfile"), "the product Dockerfiles are found");
  assert.ok(found.includes("tests/e2e/compose/systemd/Containerfile"), "the systemd Containerfile is found");
  for (const f of found) {
    if (exemptFiles.some(([file]) => file === f)) continue;
    const text = readFileSync(new URL(f, root), "utf8").replace(/\r\n/g, "\n"), args = new Map(), stages = new Set();
    for (const m of text.matchAll(/^ARG (\w+)=(\S+)$/gm)) args.set(m[1], m[2]);
    const froms = [...text.matchAll(/^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/gim)];
    assert.ok(froms.length > 0, `${f} has a FROM`);
    for (const [, ref, stage] of froms) {
      const image = ref.replace(/^\$\{(\w+)\}$/, (_, name) => args.get(name) ?? ref);
      assert.ok(image === "scratch" || stages.has(image) || image.startsWith("localhost/") || digest.test(image), `${f}: FROM ${ref} (${image}) is pinned by digest`);
      if (stage) stages.add(stage);
    }
  }
  // maven.Dockerfile checks its plugin seed in a final stage that takes only /opt/seed-m2 from the fetch stage.
  const maven = load("maven.Dockerfile");
  assert.match(maven, /^COPY maven-image-seed\.sha256 \/opt\/seed\/maven-image-seed\.sha256$/m, "maven.Dockerfile copies the seed manifest");
  assert.match(maven, /\| diff - \/opt\/seed\/maven-image-seed\.sha256/, "maven.Dockerfile compares the fetched seed with the manifest");
  const mavenFroms = [...maven.matchAll(/^FROM\s/gm)].length;
  assert.equal(mavenFroms, 2, "maven.Dockerfile has a fetch stage and a final stage");
  assert.match(maven, /^FROM \$\{MAVEN_IMAGE\} AS fetch$/m, "maven.Dockerfile runs mvn in a stage named fetch");
  const mavenFinal = maven.slice(maven.lastIndexOf("\nFROM ") + 1);
  assert.match(mavenFinal, /^FROM \$\{MAVEN_IMAGE\}$/m, "the final stage starts from the pinned base");
  assert.ok(mavenFinal.includes("COPY --from=fetch /opt/seed-m2 /opt/seed-m2"), "the final stage copies only /opt/seed-m2 from fetch");
  assert.equal([...mavenFinal.matchAll(/--from=/g)].length, 1, "the final stage copies from one place only");
  assert.match(mavenFinal, /^COPY maven-image-seed\.sha256 \/opt\/seed\/maven-image-seed\.sha256$/m, "the final stage copies the manifest from the build context");
  assert.match(mavenFinal, /\| diff - \/opt\/seed\/maven-image-seed\.sha256/, "the final stage checks the seed with the base image's tools");
  assert.ok(!/\bmvn\b/.test(mavenFinal), "the final stage runs no mvn");
  const manifest = load("maven-image-seed.sha256").trim().split("\n");
  assert.ok(manifest.length >= 100 && manifest.every((l) => /^[0-9a-f]{64}  \.\/\S+\.(jar|pom)$/.test(l)), `the seed manifest lists hashed jars and poms: ${manifest.length}`);
  for (const wanted of ["maven-dependency-plugin/3.8.1/maven-dependency-plugin-3.8.1.jar", "maven-deploy-plugin/3.1.4/maven-deploy-plugin-3.1.4.jar"])
    assert.ok(manifest.some((l) => l.endsWith(wanted)), `the seed manifest lists ${wanted}`);
}
// Compose files: every registry image (an `image:` field or a *_IMAGE build arg) carries a digest. Only images compose builds
// locally are exempt: a localhost/ reference, or ${VAR:-localhost/...} whose default is one. Nothing else may hide a registry image.
if (!process.env.NATIVE_CLIENTS_DIR) {
  const composeDir = new URL("../compose/", import.meta.url);
  const isLocal = (ref) => /^(\$\{\w+:-)?localhost\//.test(ref);
  const refs = [];
  for (const f of readdirSync(composeDir).filter((n) => n.endsWith(".yml"))) {
    const text = readFileSync(new URL(f, composeDir), "utf8").replace(/\r\n/g, "\n");
    for (const m of text.matchAll(/^\s*(?:image|\w*_IMAGE):\s*["']?([^\s"']+)["']?\s*$/gm)) refs.push([f, m[1]]);
  }
  const fakes = readFileSync(new URL("fakes.Dockerfile", composeDir), "utf8").replace(/\r\n/g, "\n");
  for (const m of fakes.matchAll(/^FROM\s+(\S+)/gm)) refs.push(["fakes.Dockerfile", m[1]]);
  const registry = refs.filter(([, ref]) => !isLocal(ref));
  assert.ok(registry.length >= 7, `the compose registry images are found: ${registry.map((r) => r[1]).join(" ")}`);
  for (const [f, ref] of registry) assert.match(ref, digest, `${f}: ${ref} is pinned by digest`);
}
// Scenario, harness and cluster sources: a registry image named in a string literal is pinned, unless listed here with its reason.
if (!process.env.NATIVE_CLIENTS_DIR) {
  const e2e = new URL("../", import.meta.url);
  const sources = [["scenarios", /\.mjs$/], ["harness", /\.mjs$/], ["cluster", /\.(sh|mjs)$/]].flatMap(([d, ext]) =>
    readdirSync(new URL(`${d}/`, e2e)).filter((n) => ext.test(n)).map((n) => `${d}/${n}`));
  // [file, reference prefix, reason]: references that are never pulled from a real registry.
  const exempt = [
    ["scenarios/service-cluster.mjs", "docker.io/team/", "fake Docker Hub fixture published by h.fakes.publishOci"],
    ["scenarios/service-cluster.mjs", "docker.io/private/", "fake Docker Hub fixture published by h.fakes.publishOci"],
    ["scenarios/service-cluster.mjs", "docker.io/x/y:z", "name only handed to node.fetch with certificates that must be refused"],
    ["scenarios/service-cluster.mjs", "ghcr.io/team/", "fake GHCR fixture published by h.fakes.publishOci"],
    ["scenarios/service-cluster.mjs", "quay.io/team/", "fake registry fixture, expected to be refused"],
    ["scenarios/service-cluster.mjs", "registry.k8s.io/pause:3.9", "text of a containerd config sample (sandbox_image) the installer rewrites, never pulled"],
    ["scenarios/service-cluster-probe.mjs", "docker.io/library/alpine:latest", "fake Docker Hub fixture (fixtures/fakes/oci.mjs); the test asserts the tag request path /manifests/latest"],
    ["cluster/run-kind-lane.sh", "registry.k8s.io/probation-lane/preloaded", "image archive built by the lane and preloaded; the name exists in no registry"],
  ];
  const quoted = /(?:--image[= ]|\bimage: )["']([^\s"'`$]+)["']/g;
  const domains = /\b((?:docker\.io|mirror\.gcr\.io|registry\.k8s\.io|mcr\.microsoft\.com|quay\.io|ghcr\.io)\/[A-Za-z0-9._\/-]*[A-Za-z0-9](?::[\w.-]*\w)?(?:@sha256:[0-9a-f]{64})?)/g;
  let found = 0;
  for (const f of sources) {
    const text = readFileSync(new URL(f, e2e), "utf8").replace(/\r\n/g, "\n");
    const refs = new Set([...text.matchAll(domains)].map((m) => m[1]));
    // localhost/ images are built by the project; hello-N names a fixture of fixtures/oci served by the fake registry.
    for (const m of text.matchAll(quoted)) if (!/^(localhost\/|hello-\d$)/.test(m[1])) refs.add(m[1]);
    for (const ref of refs) {
      found++;
      if (exempt.some(([file, prefix]) => file === f && ref.startsWith(prefix))) continue;
      assert.match(ref, digest, `${f}: ${ref} is pinned by digest`);
    }
  }
  assert.ok(found >= 20, `the scenario, harness and cluster image references are found: ${found}`);
}
const dockerfile = load("native.Dockerfile");
const defaults = [...dockerfile.matchAll(/^ARG (?:NODE|PYTHON)_IMAGE=(\S+)$/gm)].map((m) => m[1]);
assert.equal(defaults.length, 2);
for (const image of defaults) assert.match(image, /@sha256:[0-9a-f]{64}$/, `${image} is pinned by digest`);
assert.match(dockerfile, /pip install[^\n]*--require-hashes[^\n]*-r /, "tools are installed from a hashed requirements file");
const requirements = load("native-requirements.txt");
const pins = [...requirements.matchAll(/^([A-Za-z0-9_.-]+)==([^\s\\]+)/gm)].map((m) => `${m[1].toLowerCase()}==${m[2]}`);
for (const wanted of ["twine==7.0.0", "uv==0.13.5"]) assert.ok(pins.includes(wanted), `${wanted} is pinned`);
assert.ok(/--hash=sha256:[0-9a-f]{64}/.test(requirements));
const logicalLines = requirements.replace(/\\\n/g, " ").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
const unhashed = logicalLines.filter((l) => !/(\s--hash=sha256:[0-9a-f]{64})+$/.test(l));
assert.equal(unhashed.length, 0, `every requirement carries a hash, unhashed: ${unhashed.slice(0, 3).join(" | ")}`);
assert.ok(logicalLines.length >= 20, "the file lists the tools and their dependencies");
console.log("dockerfile.test: ok");
