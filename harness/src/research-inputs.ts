import { parseConfig } from './config';
import { h1ReferenceFingerprint } from './h1-runtime';
import { KnowledgeCatalog } from './knowledge';
import { canonical } from './skill-review';
import { readProject, sha256 } from './paths';
import type { ResearchInputPins, RunConfig } from './types';

/** Private operator selection. Neither field belongs in prompts or exported usage. */
export interface NativeResearchAccount {
  identityKey: string;
  accountId: string;
}

export function nativeResearchAccountTag(profileId: string, account: NativeResearchAccount, provider: string = 'openai-codex'): string {
  if (!/^[a-z][a-z0-9-]{0,47}$/.test(profileId) ||
      typeof account.identityKey !== 'string' || account.identityKey.length < 1 || account.identityKey.length > 2048 ||
      /[\u0000-\u001f\u007f]/.test(account.identityKey) ||
      typeof account.accountId !== 'string' || !/^[A-Za-z0-9_-]{1,256}$/.test(account.accountId)) {
    throw new Error('An explicit private account selection is required');
  }
  return sha256(canonical([profileId, provider, account.identityKey, account.accountId]));
}

async function currentPins(config: RunConfig): Promise<ResearchInputPins> {
  const pins: ResearchInputPins = { schemaVersion: 1 };
  if (config.profile !== 'baseline' && !config.hackerone?.exclusive) {
    const { knowledgeDigest } = await import('./experiment');
    const before = knowledgeDigest(config.knowledgeDb);
    const catalog = new KnowledgeCatalog(config);
    try {
      catalog.assertReady();
      catalog.skillContext();
    } finally { catalog.close(); }
    if (knowledgeDigest(config.knowledgeDb) !== before) throw new Error('Knowledge inputs changed during approval preflight');
    pins.knowledgeDigest = before;
  }
  if (config.profile !== 'baseline' && config.hackerone) {
    pins.h1ReferenceFingerprint = h1ReferenceFingerprint(config.hackerone);
  }
  if (config.apiSpec) pins.apiSpecSha256 = sha256(readProject(config.apiSpec));
  return pins;
}

export async function pinResearchInputs(input: RunConfig): Promise<RunConfig> {
  const config = parseConfig(input);
  return parseConfig({ ...config, inputPins: await currentPins(config) });
}

export async function verifyResearchInputPins(config: RunConfig): Promise<void> {
  if (!config.inputPins) return;
  if (canonical(await currentPins(config)) !== canonical(config.inputPins)) {
    throw new Error('Approved research inputs changed; approve a new snapshot instead of reusing this run');
  }
}
