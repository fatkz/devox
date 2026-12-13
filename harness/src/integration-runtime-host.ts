import { once } from "node:events";
import { join } from "node:path";
import { directory, isolateProcess, ROOT, STATE } from "./paths";
import {
  HEADER_BYTES, METADATA_BYTES, parseRuntimeControlRequest,
} from "./integration-runtime";
import { integrationRuntimeMetadata } from "./linux-integration-runtime";
import { readJsonHeader } from "./worker-transport";

export async function serveIntegrationRuntime(): Promise<void> {
  if (process.platform !== "linux") throw new Error("Integration metadata authority requires Linux");
  isolateProcess();
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("HARNESS_")) delete process.env[key];
  }
  process.chdir(directory(join(STATE, "integration-host")));

  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new Error("Runtime metadata request timed out")),
    30_000,
  );
  let response: object;
  try {
    const header = await readJsonHeader(process.stdin, HEADER_BYTES, controller.signal);
    if (header.remainder.length) throw new Error("Runtime metadata accepts one request only");
    const request = parseRuntimeControlRequest(header.value, ROOT);
    response = { schemaVersion: 1, ok: true, value: integrationRuntimeMetadata(request) };
  } catch (error) {
    process.exitCode = 1;
    response = {
      schemaVersion: 1,
      ok: false,
      error: (error instanceof Error ? error.message : "Runtime request rejected").slice(0, 4096),
    };
  } finally {
    clearTimeout(timer);
    process.stdin.destroy();
  }
  const line = JSON.stringify(response) + "\n";
  if (Buffer.byteLength(line) > METADATA_BYTES) {
    throw new Error("Integration metadata exceeds its response bound");
  }
  if (!process.stdout.write(line)) await once(process.stdout, "drain");
}

if (import.meta.main) await serveIntegrationRuntime();
