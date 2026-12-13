import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export interface InstalledRuntimePackage {
  name: string;
  version: string;
  root: string;
  manifest: {
    name: string;
    version: string;
    bin?: string | Record<string, string>;
    dependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
  };
}

const sdkName = "@oh-my-pi/pi-coding-agent";
const anchor = join(import.meta.dir, "../package.json");

function resolveManifest(name: string, require: NodeJS.Require): string | undefined {
  try {
    return require.resolve(`${name}/package.json`);
  } catch {
    try {
      let directory = dirname(require.resolve(name));
      for (;;) {
        const candidate = join(directory, "package.json");
        if (existsSync(candidate) && JSON.parse(readFileSync(candidate, "utf8")).name === name) {
          return candidate;
        }
        const parent = dirname(directory);
        if (parent === directory) return undefined;
        directory = parent;
      }
    } catch {
      return undefined;
    }
  }
}

function rootManifest(name: string): string {
  // Preserve the existing SDK public-import lookup. Its exports need not expose
  // a require condition or package.json.
  if (name === sdkName) {
    const entry = fileURLToPath(import.meta.resolve("@oh-my-pi/pi-coding-agent"));
    return join(dirname(dirname(entry)), "package.json");
  }
  const manifest = resolveManifest(name, createRequire(anchor));
  if (!manifest) throw new Error(`Missing installed runtime package ${name}; provision it separately`);
  return manifest;
}

function installedManifest(manifestPath: string, expectedName?: string): InstalledRuntimePackage {
  const dependencies = realpathSync(join(import.meta.dir, "../node_modules"));
  const root = realpathSync(dirname(manifestPath));
  const rel = relative(dependencies, root);
  if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || resolve(dependencies, rel) !== root) {
    throw new Error("Runtime package resolved outside the installed dependency tree");
  }
  const file = join(root, "package.json");
  if (!lstatSync(file).isFile()) throw new Error("Runtime package manifest is not a regular file");
  const manifest = JSON.parse(readFileSync(file, "utf8"));
  if (!manifest || typeof manifest !== "object" ||
      typeof manifest.name !== "string" || typeof manifest.version !== "string" ||
      expectedName !== undefined && manifest.name !== expectedName) {
    throw new Error("Invalid installed runtime package manifest");
  }
  return { name: manifest.name, version: manifest.version, root, manifest };
}

export function installedRuntimePackage(name: string): InstalledRuntimePackage {
  return installedManifest(rootManifest(name), name);
}

/**
 * The existing workspace traversal, shared with integrations. Resolve it in the
 * executing OS; never translate or forward Darwin dependency mounts to Linux.
 */
export function workspaceRuntimePaths(
  packageNames: readonly string[] = [sdkName],
): string[] {
  const roots = new Set<string>();

  const visit = (manifest: string, expectedName?: string): void => {
    const installed = installedManifest(manifest, expectedName);
    if (roots.has(installed.root)) return;
    if (roots.size >= 2048) throw new Error("Runtime dependency closure exceeds its package bound");
    roots.add(installed.root);
    const require = createRequire(join(installed.root, "package.json"));
    const dependencies = installed.manifest.dependencies ?? {};
    const optional = installed.manifest.optionalDependencies ?? {};

    for (const name of new Set([...Object.keys(dependencies), ...Object.keys(optional)])) {
      const resolved = resolveManifest(name, require);
      if (!resolved) {
        if (Object.hasOwn(optional, name)) continue;
        throw new Error(`Installed runtime dependency is missing: ${name}`);
      }
      visit(resolved, name);
    }
  };

  for (const name of packageNames) visit(rootManifest(name), name);
  return [...roots];
}
