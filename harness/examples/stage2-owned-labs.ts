import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { relative, sep } from 'node:path';
import { startLab, type LabMode } from '../src/lab';
import { directory, inside, isolateProcess, newId, readProject, sha256, STATE, writeExclusive, writeJson } from '../src/paths';

isolateProcess();
process.umask(0o077);
const privateRoot = inside(`${STATE}/evaluation-private/owned-labs`);
const output = inside(process.argv[2] ?? `${privateRoot}/${newId('deployment')}`);
const child = relative(privateRoot, output);
if (!child || child === '..' || child.startsWith(`..${sep}`)) throw new Error('Select a fresh protected owned-lab deployment directory');
if (existsSync(output)) throw new Error('Owned-lab deployment output already exists; never overwrite a previous fixture record');
directory(output);
const deploymentId = newId('owned_lab_deployment');
const alphaMode: LabMode = randomBytes(1)[0]! % 2 === 0 ? 'vulnerable' : 'fixed';
const selections: Array<{ alias: string; mode: LabMode }> = [
  { alias: 'acceptance', mode: 'vulnerable' },
  { alias: 'alpha', mode: alphaMode },
  { alias: 'beta', mode: alphaMode === 'vulnerable' ? 'fixed' : 'vulnerable' },
];
const labs: Array<{ alias: string; mode: LabMode; lab: ReturnType<typeof startLab> }> = [];
let stopping = false;
const sourcePins = {
  labSha256: sha256(readProject('harness/src/lab.ts')),
  deploymentScriptSha256: sha256(readProject('harness/examples/stage2-owned-labs.ts')),
  bunVersion: Bun.version,
};
const stop = (): void => {
  if (stopping) return;
  stopping = true;
  for (const value of labs) value.lab.stop();
  writeJson(`${output}/traffic.json`, { deploymentId, stoppedAt: new Date().toISOString(),
    instances: labs.map(value => ({ alias: value.alias, requests: value.lab.requests })) });
};
try {
  for (const value of selections) labs.push({ ...value, lab: startLab(value.mode) });
  const manifest = { schemaVersion: 1, kind: 'operator-owned-readonly-bola-lab-deployment', deploymentId,
    startedAt: new Date().toISOString(), pid: process.pid, sourcePins,
    labelsAreOperatorOnly: true, experimentPlanGenerated: false,
    instances: labs.map(value => ({ alias: value.alias, condition: value.mode,
      origin: value.lab.server.url.origin, config: value.lab.config, secrets: value.lab.secrets })) };
  writeExclusive(`${output}/operator.json`, JSON.stringify(manifest, null, 2) + '\n');
  console.log('OWNED_STAGE2_LABS_READY ' + JSON.stringify({ deploymentId,
    operatorManifest: `${output}/operator.json`, sourcePins,
    instances: labs.map(value => ({ alias: value.alias, origin: value.lab.server.url.origin })),
    experimentPlanGenerated: false, secretsPrinted: false }));
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => { stop(); process.exit(0); });
} catch (error) {
  stop();
  throw error;
}
