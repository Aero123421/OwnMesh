/**
 * #369 Day-0 custom-domain deploy helpers: hostname validation, issuer
 * selection, atomic secrets merge, and Bot Fight Mode (Error 1010) detection.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import test from "node:test";
import type * as DeployLib from "../scripts/deploy-lib.d.mts";

// deploy.mjs runs on plain Node (no type stripping), so its helpers stay .mjs;
// types come from the adjacent declaration file.
const {
  botFightGuidance,
  classifyMcpProbe,
  deploySecrets,
  issuerFromDeployOutput,
  parseDeployArgs,
  parseSecretsFile,
  validateCustomDomain,
  wranglerDeployArgs,
} = (await import(new URL("../scripts/deploy-lib.mjs", import.meta.url).href)) as typeof DeployLib;

test("custom domains must be bare public HTTPS hostnames", () => {
  assert.equal(validateCustomDomain("Mesh.Example.com"), "mesh.example.com");
  assert.equal(validateCustomDomain("https://mesh.example.com/"), "mesh.example.com");
  assert.equal(validateCustomDomain("mesh.example.com."), "mesh.example.com");
  for (const bad of [
    "", "http://mesh.example.com", "https://mesh.example.com/mcp", "https://mesh.example.com:8443", "https://u:p@mesh.example.com",
    "*.example.com", "203.0.113.7", "[2001:db8::1]", "localhost", "nas.local", "mesh.internal", "intranet",
    "ownmesh.acct.workers.dev", "-bad-.example.com", "a".repeat(64) + ".example.com",
  ]) {
    assert.throws(() => validateCustomDomain(bad), Error, bad);
  }
});

test("deploy arguments: --domain/--secrets-file in both forms, separator, and unknown flags", () => {
  assert.deepEqual(parseDeployArgs(["--", "--domain", "mesh.example.com", "--secrets-file=s.json"]), { domain: "mesh.example.com", secretsFile: "s.json", help: false });
  assert.deepEqual(parseDeployArgs(["--domain=https://mesh.example.com"]).domain, "mesh.example.com");
  assert.equal(parseDeployArgs(["-h"]).help, true);
  assert.throws(() => parseDeployArgs(["--domain"]), /requires a value/);
  assert.throws(() => parseDeployArgs(["--domain", "--secrets-file"]), /requires a value/);
  assert.throws(() => parseDeployArgs(["--route", "x"]), /unknown argument/);
});

test("issuer is the custom domain from day 0, else the printed workers.dev URL", () => {
  const output = "Uploaded ownmesh-control-plane\n  https://ownmesh-control-plane.acct.workers.dev\n";
  assert.equal(issuerFromDeployOutput(output, "mesh.example.com"), "https://mesh.example.com");
  assert.equal(issuerFromDeployOutput(output), "https://ownmesh-control-plane.acct.workers.dev");
  assert.equal(issuerFromDeployOutput("Deployed (custom domain only)"), undefined);
});

test("secrets merge pins OAUTH_ISSUER for custom domains and ships atomically with the version", () => {
  assert.deepEqual(parseSecretsFile('{"SESSION_SECRET":"s1"}'), { SESSION_SECRET: "s1" });
  assert.deepEqual(parseSecretsFile("# comment\nexport A=1\nB=\"two words\"\n"), { A: "1", B: "two words" });
  assert.throws(() => parseSecretsFile('{"A":1}'), /must be a string/);
  assert.throws(() => parseSecretsFile("not a pair"), /KEY=VALUE/);
  assert.deepEqual(deploySecrets({ A: "1" }, "mesh.example.com"), { A: "1", OAUTH_ISSUER: "https://mesh.example.com" });
  assert.deepEqual(deploySecrets(undefined, undefined), {});
  assert.throws(() => deploySecrets({ OAUTH_ISSUER: "https://old.example.com" }, "mesh.example.com"), /conflicts/);
  assert.deepEqual(wranglerDeployArgs({ domain: "mesh.example.com", secretsPath: "/tmp/x/secrets.json" }), ["deploy", "--domain", "mesh.example.com", "--secrets-file", "/tmp/x/secrets.json"]);
  assert.deepEqual(wranglerDeployArgs({}), ["deploy"]);
});

test("anonymous /mcp probe: 401 Bearer is healthy; 403 Error 1010 is Bot Fight Mode with WAF Skip guidance", () => {
  assert.deepEqual(classifyMcpProbe({ status: 401, headers: new Headers({ "www-authenticate": 'Bearer resource_metadata="x"' }), body: "" }), { kind: "ok" });
  assert.deepEqual(classifyMcpProbe({ status: 403, headers: new Headers(), body: "error code: 1010" }), { kind: "bot_fight_mode" });
  assert.deepEqual(classifyMcpProbe({ status: 403, headers: { "cf-mitigated": "challenge" }, body: "<html>Just a moment...</html>" }), { kind: "challenge" });
  assert.deepEqual(classifyMcpProbe({ status: 404, headers: new Headers(), body: "" }), { kind: "unexpected", status: 404 });
  const guidance = botFightGuidance("mesh.example.com");
  assert.match(guidance, /http\.host eq "mesh\.example\.com"/);
  assert.match(guidance, /Skip/);
  assert.match(guidance, /1010/);
});

test("an interrupted deploy removes its temporary secrets directory before exiting", async () => {
  const lib = new URL("../scripts/deploy-lib.mjs", import.meta.url).href;
  // Mirrors deploy.mjs: a private temp dir holding the secrets file, removed by the signal hook.
  const child = `
    import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
    import { tmpdir } from "node:os";
    import { join } from "node:path";
    const { cleanupOnSignal } = await import(${JSON.stringify(lib)});
    const dir = mkdtempSync(join(tmpdir(), "ownmesh-deploy-test-"));
    writeFileSync(join(dir, "secrets.json"), "{}", { mode: 0o600 });
    cleanupOnSignal(() => rmSync(dir, { recursive: true, force: true }));
    process.stdout.write(dir + "\\n");
    setInterval(() => {}, 1000);
  `;
  for (const [signal, code] of [["SIGINT", 130], ["SIGTERM", 143]] as const) {
    const proc = spawn(process.execPath, ["--input-type=module", "-e", child], { stdio: ["ignore", "pipe", "inherit"] });
    const dir = await new Promise<string>((resolve) => proc.stdout.once("data", (chunk: Buffer) => resolve(chunk.toString().trim())));
    assert.equal(existsSync(dir), true);
    const exited = new Promise<number | null>((resolve) => proc.once("exit", (status) => resolve(status)));
    proc.kill(signal);
    assert.equal(await exited, code, signal);
    assert.equal(existsSync(dir), false, `${signal} left ${dir} on disk`);
  }
});
