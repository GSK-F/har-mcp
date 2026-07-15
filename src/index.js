#!/usr/bin/env node
import { main } from "./server.js";

main().catch((err) => {
  process.stderr.write(`har-mcp failed to start: ${err?.stack || err}\n`);
  process.exit(1);
});
