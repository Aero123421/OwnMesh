#!/usr/bin/env node

import { writeFile } from "node:fs/promises";
import { MCP_V2_CATALOG_VERSION, mcpV2CatalogRevision } from "../packages/control-plane/src/mcp-v2-catalog.ts";

const current = {
  schema_version: 1,
  catalog_version: MCP_V2_CATALOG_VERSION,
  catalog_revision: await mcpV2CatalogRevision(),
  source: "packages/control-plane/src/mcp-v2-catalog.ts:MCP_V2_TOOLS",
};

await writeFile(
  new URL("../release/mcp-catalog-current.json", import.meta.url),
  `${JSON.stringify(current, null, 2)}\n`,
);
