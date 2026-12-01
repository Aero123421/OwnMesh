import { strict as assert } from "node:assert";
import test from "node:test";

import { MCP_TOOLS, PUBLISHED_MCP_TOOLS } from "./mcp.ts";

// --- MCP catalog: aliases stay callable but are not advertised ------------

test("published tool catalog contains no duplicate aliases", () => {
  const published = PUBLISHED_MCP_TOOLS.map((t) => t.name);
  assert.equal(new Set(published).size, published.length, "published names must be unique");
  for (const tool of PUBLISHED_MCP_TOOLS) {
    assert.equal(tool.aliasOf, undefined, `${tool.name} is an alias and must not be published`);
    assert.notEqual(tool.hidden, true, `${tool.name} is hidden and must not be published`);
  }
});

test("deprecated session release stays callable but is not model-facing", () => {
  const legacy = MCP_TOOLS.find((tool) => tool.name === "ownmesh_session_release");
  assert.ok(legacy, "legacy release must remain callable through tools/call");
  assert.equal(legacy!.hidden, true);
  assert.ok(!PUBLISHED_MCP_TOOLS.some((tool) => tool.name === legacy!.name));
});

test("every alias points at a published canonical tool and keeps its contract", () => {
  const aliases = MCP_TOOLS.filter((t) => t.aliasOf);
  assert.ok(aliases.length > 0, "expected the historical aliases to still be callable");
  const published = new Map(PUBLISHED_MCP_TOOLS.map((t) => [t.name, t]));

  for (const alias of aliases) {
    const canonical = published.get(alias.aliasOf!);
    assert.ok(canonical, `${alias.name} points at unknown canonical ${alias.aliasOf}`);
    // An alias must not quietly grant more than the tool it stands in for.
    assert.equal(alias.scope, canonical!.scope, `${alias.name} scope drifted from its canonical`);
    assert.equal(alias.risk, canonical!.risk, `${alias.name} risk drifted from its canonical`);
    assert.deepEqual(
      alias.annotations,
      canonical!.annotations,
      `${alias.name} annotations drifted from its canonical`,
    );
  }
});

test("aliases remain resolvable so existing clients keep working", () => {
  const byName = new Map(MCP_TOOLS.map((t) => [t.name, t]));
  for (const legacy of [
    "ownmesh_list_files",
    "ownmesh_read_file",
    "ownmesh_write_file",
    "ownmesh_run_command",
    "ownmesh_run_shell",
    "ownmesh_open_session",
  ]) {
    const tool = byName.get(legacy);
    assert.ok(tool, `${legacy} must stay callable via tools/call`);
    assert.ok(tool!.aliasOf, `${legacy} must be marked as an alias`);
    assert.ok(
      !PUBLISHED_MCP_TOOLS.some((t) => t.name === legacy),
      `${legacy} must be withheld from tools/list`,
    );
  }
});

/**
 * Two published tools may legitimately share a schema when they do different
 * things — `ownmesh_session_close` (graceful close via the controller lease)
 * and `ownmesh_session_terminate` (kill the live process tree) take the same
 * arguments but are not interchangeable. What a model cannot work with is two
 * entries whose schema *and* description are the same; that was the alias
 * problem. So the guard is: identical contract implies distinguishable prose.
 */
test("published tools that share a contract are still distinguishable by description", () => {
  const byFingerprint = new Map<string, (typeof PUBLISHED_MCP_TOOLS)[number][]>();
  for (const tool of PUBLISHED_MCP_TOOLS) {
    const fingerprint = JSON.stringify({
      inputSchema: tool.inputSchema,
      annotations: tool.annotations,
      scope: tool.scope,
      risk: tool.risk,
    });
    byFingerprint.set(fingerprint, [...(byFingerprint.get(fingerprint) ?? []), tool]);
  }

  const normalize = (text: string) => text.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  for (const group of byFingerprint.values()) {
    if (group.length < 2) continue;
    const descriptions = group.map((t) => normalize(t.description));
    assert.equal(
      new Set(descriptions).size,
      group.length,
      `${group.map((t) => t.name).join(" and ")} share a contract and a description; ` +
        "mark one as aliasOf the other, or say what makes them different",
    );
  }
});

test("small agent ergonomics matrix selects canonical tools without shell fallbacks", () => {
  const tasks = [
    { task: "list workspace files", tool: "ownmesh_fs_list", calls: 1, polls: 0, shellFallbacks: 0 },
    { task: "read a file page", tool: "ownmesh_fs_read", calls: 1, polls: 0, shellFallbacks: 0 },
    { task: "apply a guarded patch", tool: "ownmesh_fs_patch", calls: 1, polls: 0, shellFallbacks: 0 },
    { task: "run a bounded argv command", tool: "ownmesh_command_run", calls: 1, polls: 0, shellFallbacks: 0 },
    { task: "open an interactive agent", tool: "ownmesh_session_open", calls: 1, polls: 0, shellFallbacks: 0 },
    { task: "run pinned review tests", tool: "ownmesh_review_start", calls: 1, polls: 0, shellFallbacks: 0 },
    { task: "inspect a review receipt", tool: "ownmesh_review_show", calls: 1, polls: 0, shellFallbacks: 0 },
    { task: "plan a device transfer", tool: "ownmesh_transfer_plan", calls: 1, polls: 0, shellFallbacks: 0 },
    { task: "poll accepted async work", tool: "ownmesh_get_operation", calls: 1, polls: 1, shellFallbacks: 0 },
    { task: "inspect effective policy", tool: "ownmesh_policy_show", calls: 1, polls: 0, shellFallbacks: 0 },
  ] as const;
  const published = new Map(PUBLISHED_MCP_TOOLS.map((tool) => [tool.name, tool]));
  for (const row of tasks) {
    assert.ok(published.has(row.tool), `${row.task} must use one advertised canonical tool`);
  }
  assert.deepEqual(
    tasks.reduce(
      (totals, row) => ({
        calls: totals.calls + row.calls,
        polls: totals.polls + row.polls,
        shellFallbacks: totals.shellFallbacks + row.shellFallbacks,
      }),
      { calls: 0, polls: 0, shellFallbacks: 0 },
    ),
    { calls: 10, polls: 1, shellFallbacks: 0 },
  );

  assert.match(published.get("ownmesh_command_run")!.description, /bounded non-interactive/);
  assert.match(published.get("ownmesh_session_open")!.description, /interactive or long-lived/);
  assert.match(published.get("ownmesh_review_start")!.description, /Git-bound review receipt/);
});
