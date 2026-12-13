import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  openSync,
  readFileSync,
  realpathSync,
} from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { createHash } from "node:crypto";
import { inside, ROOT } from "./paths";
import { installedRuntimePackage } from "./runtime-paths";

export interface RuntimeCheck {
  name: string;
  ok: boolean;
  code: string;
  version?: string;
  patchSha256?: string;
}

const VERSION = "18.12.6";
const PACKAGES = [
  "@oh-my-pi/pi-coding-agent",
  "@oh-my-pi/pi-agent-core",
  "@oh-my-pi/pi-ai",
  "@oh-my-pi/pi-tui",
] as const;

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("invalid-object");
  }
  return value as Record<string, unknown>;
}

function boundedText(path: string, maximum = 8 * 1024 * 1024): string {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > maximum) {
      throw new Error("invalid-bounded-file");
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(
      readFileSync(fd),
    );
  } finally {
    closeSync(fd);
  }
}

function child(root: string, name: string): string {
  if (
    !name ||
    isAbsolute(name) ||
    /[\x00-\x1f\x7f\\]/.test(name) ||
    name.split("/").some(part => !part || part === "." || part === "..")
  ) {
    throw new Error("invalid-patch-path");
  }
  const path = resolve(root, name);
  const rel = relative(root, path);
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error("patch-path-escape");
  }
  return path;
}

function lines(text: string): string[] {
  const result = text.split("\n");
  if (text.endsWith("\n")) result.pop();
  return result;
}

function patchName(line: string): string | null {
  const value = line.slice(4).split("\t", 1)[0];
  if (value === "/dev/null") return null;
  if (!value.startsWith("a/") && !value.startsWith("b/")) {
    throw new Error("unsupported-patch-header");
  }
  return value.slice(2);
}

function checkedNumber(value: string | undefined, fallback: number): number {
  const result = value === undefined ? fallback : Number(value);
  if (!Number.isSafeInteger(result) || result < 0 || result > 1_000_000) {
    throw new Error("invalid-patch-count");
  }
  return result;
}

function verifyPostimages(packageRoot: string, patch: string): void {
  const source = lines(patch);
  const files = new Map<string, string[]>();
  let oldName: string | null | undefined;
  let newName: string | null | undefined;
  let checkedHunks = 0;

  for (let index = 0; index < source.length; index++) {
    const line = source[index];

    if (line.startsWith("--- ")) {
      oldName = patchName(line);
      newName = undefined;
      continue;
    }
    if (line.startsWith("+++ ")) {
      newName = patchName(line);
      continue;
    }
    if (!line.startsWith("@@ ")) continue;

    if (oldName === undefined || newName === undefined) {
      throw new Error("hunk-without-file");
    }

    const header =
      /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:.*)$/.exec(line);
    if (!header) throw new Error("invalid-hunk");

    const oldCount = checkedNumber(header[2], 1);
    const newStart = checkedNumber(header[3], 0);
    const newCount = checkedNumber(header[4], 1);
    let oldRemaining = oldCount;
    let newRemaining = newCount;
    const expected: string[] = [];
    let noNewline = false;
    let previousPrefix = "";

    while (oldRemaining > 0 || newRemaining > 0) {
      const body = source[++index];
      if (body === undefined) throw new Error("truncated-hunk");
      const prefix = body[0];
      if (prefix === " ") {
        oldRemaining--;
        newRemaining--;
        expected.push(body.slice(1));
      } else if (prefix === "-") {
        oldRemaining--;
      } else if (prefix === "+") {
        newRemaining--;
        expected.push(body.slice(1));
      } else if (body === "\\ No newline at end of file") {
        if (previousPrefix !== "-") noNewline = true;
        continue;
      } else {
        throw new Error("invalid-hunk-body");
      }
      previousPrefix = prefix;
      if (oldRemaining < 0 || newRemaining < 0) {
        throw new Error("hunk-count-mismatch");
      }
    }

    if (source[index + 1] === "\\ No newline at end of file") {
      if (previousPrefix !== "-") noNewline = true;
      index++;
    }

    if (expected.length !== newCount) {
      throw new Error("postimage-count-mismatch");
    }

    if (newName === null) {
      if (oldName === null || existsSync(child(packageRoot, oldName))) {
        throw new Error("deleted-postimage-present");
      }
    } else {
      let installed = files.get(newName);
      if (!installed) {
        const path = child(packageRoot, newName);
        const canonical = realpathSync(path);
        if (canonical !== path) {
          throw new Error("symlinked-postimage");
        }
        const text = boundedText(path);
        if (noNewline && text.endsWith("\n")) {
          throw new Error("postimage-newline-mismatch");
        }
        installed = lines(text);
        files.set(newName, installed);
      }

      const start = newCount === 0 ? newStart : newStart - 1;
      if (
        start < 0 ||
        start + newCount > installed.length ||
        expected.some((value, offset) => installed![start + offset] !== value)
      ) {
        throw new Error("installed-postimage-mismatch");
      }
      if (oldName === null && installed.length !== newCount) {
        throw new Error("new-file-postimage-mismatch");
      }
    }

    checkedHunks++;
  }

  if (checkedHunks === 0) throw new Error("empty-maintained-patch");
}

export function inspectWorkbenchRuntime(): RuntimeCheck[] {
  const checks: RuntimeCheck[] = [{
    name: "bun",
    ok: Bun.version === "1.4.2",
    code: Bun.version === "1.4.2" ? "pinned-runtime" : "runtime-pin-mismatch",
    version: Bun.version,
  }];

  let patches: Record<string, unknown>;
  try {
    const manifest = object(JSON.parse(
      boundedText(inside("harness/package.json"), 128 * 1024),
    ));
    patches = object(manifest.patchedDependencies);
  } catch {
    return [
      ...checks,
      ...PACKAGES.map(name => ({
        name,
        ok: false,
        code: "maintained-patch-configuration-unavailable",
      })),
    ];
  }

  for (const name of PACKAGES) {
    try {
      const installed = installedRuntimePackage(name);
      if (installed.version !== VERSION) {
        checks.push({
          name,
          version: installed.version,
          ok: false,
          code: "package-pin-mismatch",
        });
        continue;
      }

      const configured = patches[`${name}@${VERSION}`];
      if (typeof configured !== "string") {
        throw new Error("missing-maintained-patch");
      }

      const patchRoot = inside("harness/patches");
      const patchPath = inside(join(ROOT, "harness", configured));
      const rel = relative(patchRoot, patchPath);
      if (
        !rel ||
        rel === ".." ||
        rel.startsWith(`..${sep}`) ||
        isAbsolute(rel) ||
        !patchPath.endsWith(".patch")
      ) {
        throw new Error("invalid-maintained-patch-path");
      }

      const patch = boundedText(patchPath);
      verifyPostimages(installed.root, patch);
      checks.push({
        name,
        version: installed.version,
        ok: true,
        code: "installed-maintained-postimages-match",
        patchSha256: createHash("sha256").update(patch).digest("hex"),
      });
    } catch {
      checks.push({
        name,
        ok: false,
        code: "maintained-patch-missing-or-not-installed",
      });
    }
  }
  return checks;
}
