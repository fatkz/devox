import assert from "node:assert/strict";
import { sep } from "node:path";
import { inside, readProject, STATE } from "../../src/paths";
import { serveModelLedger } from "../../src/model-ledger-host";

const configPath = inside(process.argv[2] ?? "");
assert(configPath.startsWith(STATE + sep + "tests" + sep));
await serveModelLedger(JSON.parse(readProject(configPath)));
