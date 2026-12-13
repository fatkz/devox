import { constants, closeSync, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { createHash, randomUUID } from "node:crypto";

export const ROOT = resolve(import.meta.dir, "../..");
export const STATE = resolve(ROOT, ".state/harness");
export const RUNS = resolve(ROOT, "harness/runs");
export function sha256(data: string | Uint8Array): string { return createHash("sha256").update(data).digest("hex"); }
export function newId(prefix: string): string { return `${prefix}_${randomUUID().replaceAll("-", "")}`; }

export function inside(value: string): string {
  const path = resolve(isAbsolute(value) ? value : resolve(ROOT, value));
  const rel = relative(ROOT, path);
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) throw new Error("Path is outside the project");
  let cursor = ROOT;
  if (lstatSync(ROOT).isSymbolicLink()) throw new Error("Project root cannot be a symlink");
  for (const part of rel.split(sep).filter(Boolean)) {
    cursor = resolve(cursor, part);
    try {
      if (lstatSync(cursor).isSymbolicLink()) throw new Error("Symlinked artifact paths are not permitted");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }
  return path;
}
export function directory(value: string): string {
  const path = inside(value);
  mkdirSync(path, { recursive: true, mode: 0o700 });
  inside(path);
  return path;
}
export function readProject(value: string): string {
  const path = inside(value);
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    if (!fstatSync(fd).isFile()) throw new Error("Expected a regular project file");
    return readFileSync(fd, "utf8");
  } finally { closeSync(fd); }
}
export function writeExclusive(value: string, content: string | Uint8Array): void {
  const path = inside(value);
  directory(dirname(path));
  const fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
  try { writeFileSync(fd, content); } finally { closeSync(fd); }
}
export function writeAtomic(value: string, content: string | Uint8Array): void {
  const path = inside(value);
  directory(dirname(path));
  const temp = `${path}.${newId("tmp")}`;
  writeExclusive(temp, content);
  inside(path);
  renameSync(temp, path);
}
export function writeJson(value: string, content: unknown): void {
  writeAtomic(value, JSON.stringify(content, null, 2) + "\n");
}

/** This affects only this new process, not the installed OMP or its parent. */
export function isolateProcess(): void {
  const retained: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined && (key.startsWith("HARNESS_") ||
      ["PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "COLORFGBG", "COLUMNS", "LINES", "NO_COLOR", "FORCE_COLOR"].includes(key))) retained[key] = value;
  }
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, retained, {
    HOME: directory(`${STATE}/home`),
    TMPDIR: directory(`${STATE}/tmp`),
    TMP: directory(`${STATE}/tmp`),
    TEMP: directory(`${STATE}/tmp`),
    XDG_CACHE_HOME: directory(`${STATE}/cache`),
    XDG_CONFIG_HOME: directory(`${STATE}/config`),
    XDG_DATA_HOME: directory(`${STATE}/data`),
    XDG_STATE_HOME: directory(`${STATE}/data`),
    BUN_INSTALL_CACHE_DIR: directory(`${STATE}/bun-cache`),
    OTEL_SDK_DISABLED: "true",
    DO_NOT_TRACK: "1",
  });
  process.umask(0o077);
}
