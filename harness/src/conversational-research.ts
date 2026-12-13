import { Database } from 'bun:sqlite';
import { join } from 'node:path';
import { type } from '@oh-my-pi/omptype';
import type { ToolDefinition } from '@oh-my-pi/pi-coding-agent';
import type { ChatAccount } from './chat-store';
import type { CodexGateway } from './codex-gateway';
import type { BrowserExecutionOptions } from './browser-research';
import { parseConfig, publicConfig } from './config';
import { executeResearch } from './controller';
import { nativeResearchAccountTag, pinResearchInputs, verifyResearchInputPins, type NativeResearchAccount } from './research-inputs';
import { summarizeModelAttempts } from './model-ledger';
import { newId, sha256 } from './paths';
import { runDirectory, verifyRun } from './report';
import { canonical } from './skill-review';
import { isNativeCodexModel, type ConversationRunBinding, type ModelBudget, type Profile, type RunConfig, type Target } from './types';
import { createExperimentPlan, executeExperiment, experimentReport, profileConfig, type ExperimentPlan } from './experiment';
import { inspectCoverage } from './coverage';

export interface ConversationalResearchProgram {
  id: string; label: string; config: RunConfig; profiles: readonly Profile[];
  modelBudget: Pick<ModelBudget, 'maxRequests' | 'maxOutputTokens' | 'maxTotalTokens'>;
  maxSeconds: number;
}
export interface ResearchProposalInput {
  programId: string; objective: string; profile: Profile; targets?: Target[];
  maxRequests?: number; maxSeconds?: number;
  modelBudget?: Pick<ModelBudget, 'maxRequests' | 'maxOutputTokens' | 'maxTotalTokens'>;
}
export interface ResearchReview {
  proposalId: string; chatId: string; digest: string; configuration: Record<string, unknown>;
  authorization: { targetTraffic: 'only-after-one-use-claim'; researcher: 'restricted-broker-tools';
    validator: 'private-operator-recipes'; usageAuthority: 'existing-codex-gateway-and-account';
    price: 'subscription-price-unknown'; outputLimit: 'admission-bound-not-provider-enforced' };
}
export interface ExperimentReview {
  experimentId: string; chatId: string; digest: string;
  configuration: Record<string, unknown>;
  trials: ExperimentPlan['trials']; limits: ExperimentPlan['limits'];
  sharedGrant: ChatAccount['config']['budget'];
  transport: CodexGateway['transportProvenance'];
  history: 'fresh-restricted-research-session-per-trial';
}
export interface ConversationalResearchOptions {
  account: ChatAccount; gateway: CodexGateway; programs: readonly ConversationalResearchProgram[];
  /** Parent-selected contained browser backend, never a proposal field. */
  browser?: BrowserExecutionOptions;
  currentModel(chatId: string): { provider: string; id: string } | undefined;
  /** Explicit operator-selected native identity, never inferred from request metadata. */
  currentAccount(chatId: string): NativeResearchAccount | undefined;
  /** Native UI installs an explicit private actor-secret lease; headless callers retain their existing explicit environment contract. */
  withActorSecrets?<T>(config: RunConfig, operation: () => Promise<T>): Promise<T>;
  review(value: ResearchReview): Promise<{ approved: true; digest: string } | { approved: false }>;
  reviewExperiment?(review: ExperimentReview, config: RunConfig): Promise<{ approved: true; digest: string } | { approved: false }>;
}
export interface ResearchHandle { approvalId: string; started: Promise<string>; completion: Promise<Record<string, unknown>> }
export interface ExperimentHandle { experimentId: string; started: Promise<string>; completion: Promise<Record<string, unknown>> }
interface StoredProposal { schemaVersion: 1; id: string; chatId: string; programId: string; programDigest: string; input: ResearchProposalInput; digest: string }
interface ActiveRun { approvalId: string; chatId: string; runId?: string; controller: AbortController; handle: ResearchHandle }

const proposalParameters = type({ proposal: type('string') });
const FINDING_RANK: Readonly<Record<string, number>> = Object.freeze({ candidate: 0, inconclusive: 1, "ruled-out": 2, confirmed: 3 });

function immutable<T>(value: T): T {
  const result = JSON.parse(canonical(value)) as T;
  const freeze = (item: unknown): void => {
    if (item === null || typeof item !== 'object' || Object.isFrozen(item)) return;
    for (const child of Object.values(item)) freeze(child);
    Object.freeze(item);
  };
  freeze(result); return result;
}
function object(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error(`Invalid ${label}`);
  return value as Record<string, unknown>;
}
function bounded(value: unknown, ceiling: number, label: string): number {
  const selected = value === undefined ? ceiling : value;
  if (!Number.isSafeInteger(selected) || Number(selected) < 1 || Number(selected) > ceiling) throw new Error(`${label} exceeds the operator program bound`);
  return Number(selected);
}
function narrower(target: Target, source: Target): boolean {
  return target.id === source.id && target.origin === source.origin && (!target.allowLocal || source.allowLocal) &&
    target.methods.every(method => source.methods.includes(method)) && target.pathPrefixes.every(path =>
      source.pathPrefixes.some(prefix => prefix === '/' || path === prefix.replace(/\/$/, '') || path.startsWith(prefix.replace(/\/$/, '') + '/')));
}
function safeReport(report: Record<string, unknown>): Record<string, unknown> {
  const accepted = Array.isArray(report.accepted) ? report.accepted : [];
  return { schemaVersion: 1, runId: report.runId, status: report.status, profile: report.profile,
    conversation: report.conversation, integrity: report.integrity, eventSealVerified: report.eventSealVerified,
    recordsSealVerified: report.recordsSealVerified, evidenceManifestDigest: report.evidenceManifestDigest,
    modelTransportSource: report.modelTransportSource, modelUsage: report.modelUsage, modelUsageAuthority: report.modelUsageAuthority,
    hostExecutionOverrides: report.hostExecutionOverrides, targetTransportSource: report.targetTransportSource,
    coverage: report.coverage, browserExecution: report.browserExecution ?? null,
    startedAt: report.startedAt, finishedAt: report.finishedAt, durationMs: report.durationMs,
    accepted: accepted.map(value => { const item = object(value, 'verified finding'); return {
      caseId: item.caseId, verdict: item.verdict, reason: item.reason, receiptIds: item.receiptIds, checks: item.checks,
    }; }), cases: report.cases, engagement: report.engagement ?? null, h1ReferenceEvidence: report.h1ReferenceEvidence ?? null,
    failure: report.failure, cleanupFailure: report.cleanupFailure, findingsAuthority: 'independent-checker-only',
    exhaustiveCoverageClaimed: false, privateReferenceBodiesIncluded: false, audience: 'operator-only' };
}

export function createConversationalResearch(options: ConversationalResearchOptions) {
  const { account, gateway } = options;
  const programs = new Map<string, ConversationalResearchProgram>();
  for (const input of options.programs) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(input.id) || programs.has(input.id) || typeof input.label !== 'string' ||
        !input.label.trim() || input.label.length > 160 || !input.profiles.length || input.profiles.length > 3 ||
        new Set(input.profiles).size !== input.profiles.length || input.profiles.some(profile => !['baseline', 'rag', 'skill-rag'].includes(profile))) {
      throw new Error('Invalid conversational research program');
    }
    const config = parseConfig(input.config);
    if (config.execution === 'offline-fixture') throw new Error('Offline fixtures are not live conversational research programs');
    for (const key of ['maxRequests', 'maxOutputTokens', 'maxTotalTokens'] as const) {
      bounded(input.modelBudget[key], account.config.budget[key], 'Research program model budget');
    }
    if (input.modelBudget.maxRequests > 32 || input.modelBudget.maxOutputTokens > input.modelBudget.maxTotalTokens ||
        !Number.isSafeInteger(input.maxSeconds) || input.maxSeconds < 1 || input.maxSeconds > 3600) throw new Error('Invalid conversational research limits');
    programs.set(input.id, immutable({ ...input, config }));
  }
  const active = new Map<string, ActiveRun>();
  const comparisons = new Map<string, { chatId: string; controller: AbortController; handle: ExperimentHandle }>();
  const assertChat = (chatId: string): void => {
    if (!account.sessions().some(session => session.id === chatId)) throw new Error('Unknown private chat session');
  };
  const keyFor = (id: string): string => {
    if (!/^research_proposal_[a-f0-9]{32}$/.test(id)) throw new Error('Invalid research proposal identity');
    return `research_proposal:${id}`;
  };
  const normalize = (value: unknown, program: ConversationalResearchProgram): ResearchProposalInput => {
    const raw = object(value, 'research proposal');
    if (Object.keys(raw).some(key => !['programId', 'objective', 'profile', 'targets', 'maxRequests', 'maxSeconds', 'modelBudget'].includes(key)) ||
        raw.programId !== program.id || typeof raw.objective !== 'string' || !raw.objective.trim() || raw.objective.length > 4000 ||
        !program.profiles.includes(raw.profile as Profile)) throw new Error('A proposal cannot carry execution, credential or checker authority');
    const b = raw.modelBudget === undefined ? {} : object(raw.modelBudget, 'model sublimit');
    if (Object.keys(b).some(key => !['maxRequests', 'maxOutputTokens', 'maxTotalTokens'].includes(key))) throw new Error('Unknown model sublimit');
    const budget = { maxRequests: bounded(b.maxRequests, program.modelBudget.maxRequests, 'Model requests'),
      maxOutputTokens: bounded(b.maxOutputTokens, program.modelBudget.maxOutputTokens, 'Output reservation'),
      maxTotalTokens: bounded(b.maxTotalTokens, program.modelBudget.maxTotalTokens, 'Model tokens') };
    if (budget.maxOutputTokens > budget.maxTotalTokens) throw new Error('Output reservation exceeds model tokens');
    const config = parseConfig({ ...program.config, objective: raw.objective, profile: raw.profile,
      targets: raw.targets === undefined ? program.config.targets : raw.targets,
      skillIds: raw.profile === 'skill-rag' ? program.config.skillIds : [],
      maxRequests: bounded(raw.maxRequests, program.config.maxRequests, 'Target requests'),
      timeBudget: { schemaVersion: 1, maxSeconds: bounded(raw.maxSeconds, program.maxSeconds, 'Run duration'),
        cleanupSeconds: program.config.timeBudget?.cleanupSeconds ?? 0 } });
    if (config.targets.length > 8 || config.targets.some(target => !program.config.targets.some(source => narrower(target, source)))) {
      throw new Error('Proposed target scope exceeds the operator program');
    }
    return { programId: program.id, objective: config.objective, profile: config.profile, targets: config.targets,
      maxRequests: config.maxRequests, maxSeconds: config.timeBudget!.maxSeconds, modelBudget: budget };
  };
  const readProposal = (chatId: string, id: string): StoredProposal => {
    assertChat(chatId);
    const encoded = account.get(keyFor(id));
    if (!encoded) throw new Error('Unknown research proposal');
    const proposal = JSON.parse(encoded) as StoredProposal;
    const program = programs.get(proposal.programId);
    if (proposal.schemaVersion !== 1 || proposal.id !== id || proposal.chatId !== chatId || !program ||
        proposal.programDigest !== sha256(canonical(program)) || proposal.digest !== sha256(canonical(proposal.input)) ||
        canonical(normalize(proposal.input, program)) !== canonical(proposal.input)) throw new Error('Research proposal or operator program changed');
    return proposal;
  };
  const selection = (chatId: string) => {
    const model = options.currentModel(chatId), selected = options.currentAccount(chatId);
    if (!model || (model.provider !== 'openai-codex' && model.provider !== 'anthropic') || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(model.id) || !selected) {
      throw new Error('Select an admitted native model and private account in the operator UI first');
    }
    return { provider: model.provider, id: model.id, accountTag: nativeResearchAccountTag(account.config.profileId, selected, account.config.provider) };
  };
  const reviewFor = (proposalId: string, chatId: string, config: RunConfig): ResearchReview => immutable({
    proposalId, chatId, digest: sha256(canonical(config)), configuration: publicConfig(config),
    authorization: { targetTraffic: 'only-after-one-use-claim', researcher: 'restricted-broker-tools',
      validator: 'private-operator-recipes', usageAuthority: 'existing-codex-gateway-and-account',
      price: 'subscription-price-unknown', outputLimit: 'admission-bound-not-provider-enforced' },
  });
  const propose = (chatId: string, value: unknown) => {
    assertChat(chatId);
    if (Buffer.byteLength(canonical(value)) > 16384) throw new Error('Research proposal exceeds its byte bound');
    const raw = object(value, 'research proposal');
    const program = typeof raw.programId === 'string' ? programs.get(raw.programId) : undefined;
    if (!program) throw new Error('Unknown operator research program');
    const input = normalize(raw, program);
    if ((account.db.query("SELECT COUNT(*) AS n FROM meta WHERE key LIKE 'research_proposal:%'").get() as { n: number }).n >= 64) throw new Error('Research proposal allowance exhausted');
    const id = newId('research_proposal');
    const proposal: StoredProposal = { schemaVersion: 1, id, chatId, programId: program.id,
      programDigest: sha256(canonical(program)), input, digest: sha256(canonical(input)) };
    account.set(keyFor(id), canonical(proposal));
    account.event('research_scope_proposed', { proposalId: id, chatId, digest: proposal.digest, programId: program.id });
    return { proposalId: id, digest: proposal.digest, state: 'awaiting-operator-approval', objective: input.objective,
      profile: input.profile, targets: input.targets, limits: { targetRequests: input.maxRequests, model: input.modelBudget, maxSeconds: input.maxSeconds },
      approved: false, targetTrafficStarted: false };
  };
  const pinnedConfig = async (program: ConversationalResearchProgram, input: ResearchProposalInput, selected: ReturnType<typeof selection>): Promise<RunConfig> =>
    immutable(await pinResearchInputs(parseConfig({ ...program.config, objective: input.objective,
      profile: input.profile, targets: input.targets, maxRequests: input.maxRequests,
      skillIds: input.profile === 'skill-rag' ? program.config.skillIds : [],
      timeBudget: { schemaVersion: 1, maxSeconds: input.maxSeconds, cleanupSeconds: program.config.timeBudget?.cleanupSeconds ?? 0 },
      model: { backend: 'native-codex', provider: selected.provider as 'openai-codex' | 'anthropic', authProfileId: account.config.profileId,
        authAccountTag: selected.accountTag, id: selected.id, timeoutSeconds: Math.min(300, input.maxSeconds!), ...input.modelBudget } })));

  const approve = async (chatId: string, proposalId: string) => {
    const proposal = readProposal(chatId, proposalId), program = programs.get(proposal.programId)!;
    const selected = selection(chatId);
    const config = await pinnedConfig(program, proposal.input, selected);
    if (canonical(selection(chatId)) !== canonical(selected)) throw new Error('Operator selection changed during input pinning');
    const review = reviewFor(proposalId, chatId, config);
    const decision = await options.review(review);
    if (!decision.approved) { account.event('research_scope_declined', { proposalId, chatId, digest: review.digest }); return null; }
    if (decision.digest !== review.digest || canonical(selection(chatId)) !== canonical(selected)) throw new Error('Operator approval or selection differs from the displayed snapshot');
    const saved = account.approveResearch(chatId, config);
    if (saved.configDigest !== review.digest) throw new Error('Stored approval differs from the reviewed configuration');
    return { id: saved.id, configDigest: saved.configDigest, proposalId };
  };
  const launch = (chatId: string, approval: ReturnType<ChatAccount['researchApproval']>, config: RunConfig, resumeId?: string): ResearchHandle => {
    if (active.size || comparisons.size) throw new Error('Finish or cancel the current controlled research operation first');
    const controller = new AbortController(), started = Promise.withResolvers<string>();
    const binding: ConversationRunBinding = { schemaVersion: 1, chatId, approvalId: approval.id,
      authProfileId: account.config.profileId, approvedConfigDigest: approval.configDigest };
    let entry!: ActiveRun;
    const execute = () => executeResearch(config, resumeId, {
      signal: controller.signal, conversation: binding,
      nativeResearch: { profileId: account.config.profileId, gateway, currentAccount: options.currentAccount },
      browser: options.browser,
      onRunStarted: runId => {
        if (resumeId) { if (runId !== resumeId || approval.runId !== runId) throw new Error('Resume changed its linked run'); }
        else account.linkRun(approval.id, runId);
        entry.runId = runId; started.resolve(runId);
      },
    });
    const completion = Promise.resolve().then(() => options.withActorSecrets ? options.withActorSecrets(config, execute) : execute())
      .then(summary => safeReport(verifyRun(String(summary.runId)))).catch(error => { started.reject(error); throw error; })
      .finally(() => { active.delete(approval.id); });
    void started.promise.catch(() => {});
    void completion.catch(() => {});
    const handle: ResearchHandle = { approvalId: approval.id, started: started.promise, completion };
    entry = { approvalId: approval.id, chatId, runId: resumeId, controller, handle };
    active.set(approval.id, entry);
    return handle;
  };
  const start = (chatId: string, approvalId: string): ResearchHandle => {
    assertChat(chatId);
    const approval = account.researchApproval(approvalId);
    if (approval.chatId !== chatId || approval.claimed || approval.runId !== null || active.size || comparisons.size) throw new Error('Research approval is unrelated, consumed, or another run is active');
    if (!isNativeCodexModel(approval.config.model) || selection(chatId).accountTag !== approval.config.model.authAccountTag) throw new Error('The approved private account selection changed');
    return launch(chatId, approval, account.claimResearch(approvalId));
  };
  const resume = async (chatId: string, runId: string): Promise<ResearchHandle> => {
    assertChat(chatId);
    const approval = account.researchRun(runId);
    if (approval.chatId !== chatId || !approval.claimed || active.size || comparisons.size) throw new Error('Unrelated or active research run');
    const prior = verifyRun(runId);
    if (prior.eventSealVerified !== true || prior.recordsSealVerified !== true) throw new Error('Resume requires the existing verified run seal');
    await verifyResearchInputPins(approval.config);
    const selected = selection(chatId);
    if (!isNativeCodexModel(approval.config.model) || selected.accountTag !== approval.config.model.authAccountTag) throw new Error('The approved private account selection changed');
    const review = reviewFor(approval.id, chatId, approval.config), decision = await options.review(review);
    if (!decision.approved || decision.digest !== review.digest || canonical(selection(chatId)) !== canonical(selected)) throw new Error('Operator did not approve the unchanged resume snapshot');
    return launch(chatId, approval, approval.config, runId);
  };
  const status = async (chatId: string, runId: string): Promise<Record<string, unknown>> => {
    assertChat(chatId);
    const approval = account.researchRun(runId);
    if (approval.chatId !== chatId) throw new Error('Unrelated research run');
    const db = new Database(join(runDirectory(runId), 'run.sqlite'), { readonly: true });
    try {
      db.exec('PRAGMA query_only=ON');
      const meta = Object.fromEntries((db.query('SELECT key,value FROM meta').all() as { key: string; value: string }[]).map(row => [row.key, row.value]));
      const counts = { targetRequests: Number(meta.target_dispatch_count ?? 0),
        candidates: (db.query('SELECT COUNT(*) AS n FROM proposals').get() as { n: number }).n,
        validations: (db.query('SELECT COUNT(*) AS n FROM validations').get() as { n: number }).n };
      if (meta.status !== 'running') return { ...safeReport(verifyRun(runId)), ...counts };
      let usage: Record<string, unknown>;
      try { usage = summarizeModelAttempts((await gateway.researchSnapshot(runId, Number(meta.generation))).attempts); }
      catch { usage = { usageCertainty: 'authority-query-unavailable', totalCostUsd: null }; }
      return { runId, status: 'running', profile: approval.config.profile, approvalId: approval.id,
        ...counts, modelUsage: usage, verifiedReportAvailable: false, audience: 'operator-only' };
    } finally { db.close(); }
  };
  const cancel = (chatId: string, runId: string): void => {
    assertChat(chatId);
    const approval = account.researchRun(runId), current = active.get(approval.id);
    if (approval.chatId !== chatId || !current || current.runId !== runId) throw new Error('No active owned research operation for this run');
    current.controller.abort(new Error('operator-cancelled'));
  };
  const report = async (chatId: string, runId: string): Promise<Record<string, unknown>> => {
    assertChat(chatId);
    if (account.researchRun(runId).chatId !== chatId) throw new Error('Unrelated research run');
    return safeReport(verifyRun(runId));
  };
  const coverage = async (chatId: string, runId: string): Promise<Record<string, unknown>> => {
    assertChat(chatId);
    if (account.researchRun(runId).chatId !== chatId) throw new Error('Unrelated research run');
    const verified = verifyRun(runId);
    return { runId, http: inspectCoverage(runId), engagement: verified.engagement ?? null, assurance: verified.evidenceAssurance };
  };
  const engagementStatus = async (chatId: string, runId: string): Promise<Record<string, unknown>> => {
    const verified = await report(chatId, runId);
    return { runId, status: verified.status, engagement: verified.engagement ?? null, partialIsNotNegative: true };
  };
  const findings = async (chatId: string, runId: string): Promise<Record<string, unknown>> => {
    const verified = await report(chatId, runId), engagement = object(verified.engagement ?? {}, 'engagement report');
    const rows = Array.isArray(engagement.findings) ? engagement.findings : [];
    return { runId, findings: rows, reportable: rows.filter(value => object(value, 'engagement finding').reportable === true),
      independentAccepted: verified.accepted, source: 'sealed-engagement-and-independent-checker-only' };
  };
  const engagementPortfolio = async (chatId: string, engagementId?: string): Promise<Record<string, unknown>> => {
    assertChat(chatId);
    if (engagementId !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(engagementId)) throw new Error('Invalid engagement identity');
    const rows = account.db.query("SELECT run_id AS runId FROM research_approvals WHERE chat_id=? AND run_id IS NOT NULL ORDER BY approved_at").all(chatId) as { runId: string }[];
    const runs: Record<string, unknown>[] = [], findings = new Map<string, Record<string, unknown>>();
    for (const row of rows) {
      const db = new Database(join(runDirectory(row.runId), 'run.sqlite'), { readonly: true });
      let status: string | undefined;
      try { status = (db.query("SELECT value FROM meta WHERE key='status'").get() as { value: string } | null)?.value; }
      finally { db.close(); }
      if (status === 'running') { runs.push({ runId: row.runId, status: 'running', engagement: null }); continue; }
      const verified = safeReport(verifyRun(row.runId));
      const engagement = verified.engagement;
      if (!engagement || typeof engagement !== 'object' || Array.isArray(engagement)) continue;
      const value = engagement as Record<string, unknown>;
      if (engagementId !== undefined && value.engagementId !== engagementId) continue;
      runs.push({ runId: row.runId, status: verified.status, engagementId: value.engagementId, phase: value.phase, summary: value.summary });
      for (const entry of Array.isArray(value.findings) ? value.findings : []) {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
        const finding = entry as Record<string, unknown>, fingerprint = finding.fingerprint;
        if (typeof fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(fingerprint)) continue;
        const previous = findings.get(fingerprint);
        if (!previous || (FINDING_RANK[String(finding.status)] ?? -1) > (FINDING_RANK[String(previous.status)] ?? -1)) findings.set(fingerprint, { ...finding, runId: row.runId });
      }
    }
    const values = [...findings.values()];
    return { schemaVersion: 1, engagementId: engagementId ?? null, runs, uniqueFindings: values,
      reportableFindings: values.filter(value => value.reportable === true), partialIsNotNegative: true,
      scope: 'sealed chat-owned runs only; running/unverified runs never contribute findings' };
  };
  const comparisonOwner = (chatId: string, id: string) => {
    assertChat(chatId);
    if (!/^experiment_[a-f0-9]{32}$/.test(id)) throw new Error('Invalid owned experiment identity');
    const encoded = account.get(`native_experiment:${id}`);
    if (!encoded) throw new Error('Unknown owned experiment');
    const value = JSON.parse(encoded) as { schemaVersion: number; chatId: string; planDigest: string; approvals: string[] };
    if (value.schemaVersion !== 1 || value.chatId !== chatId || !/^[a-f0-9]{64}$/.test(value.planDigest)) throw new Error('Unrelated experiment');
    return value;
  };
  const comparisonReport = (chatId: string, id: string): Record<string, unknown> => {
    const owned = comparisonOwner(chatId, id), result = experimentReport(id);
    if (result.planDigest !== owned.planDigest) throw new Error('Owned experiment plan changed');
    return result;
  };
  const compare = async (chatId: string, value: unknown, repetitions: number): Promise<ExperimentHandle | null> => {
    assertChat(chatId);
    if (active.size || comparisons.size) throw new Error('Finish or cancel the current controlled research operation first');
    if (!options.reviewExperiment) throw new Error('No private operator comparison review is installed');
    if (Buffer.byteLength(canonical(value)) > 16384) throw new Error('Comparison proposal exceeds its byte bound');
    const raw = object(value, 'comparison proposal');
    const program = typeof raw.programId === 'string' ? programs.get(raw.programId) : undefined;
    if (!program || 'profile' in raw || !(['baseline', 'rag', 'skill-rag'] as const).every(profile => program.profiles.includes(profile))) throw new Error('Comparison requires an operator program permitting all three profiles');
    const input = normalize({ ...raw, profile: 'skill-rag' }, program), selected = selection(chatId);
    const config = await pinnedConfig(program, input, selected);
    const plan = immutable(createExperimentPlan(config, repetitions)), digest = sha256(canonical(plan));
    if (plan.limits.modelAttempts > account.config.budget.maxRequests || plan.limits.reservedTokens > account.config.budget.maxTotalTokens) {
      throw new Error('Aggregate comparison limits exceed the existing shared grant; narrow the program or proposal limits without resetting usage');
    }
    const review: ExperimentReview = immutable({ experimentId: plan.experimentId, chatId, digest, configuration: publicConfig(config),
      trials: plan.trials, limits: plan.limits, sharedGrant: account.config.budget, transport: gateway.transportProvenance,
      history: 'fresh-restricted-research-session-per-trial' });
    const decision = await options.reviewExperiment(review, config);
    if (!decision.approved) return null;
    await verifyResearchInputPins(config);
    if (decision.digest !== digest || canonical(selection(chatId)) !== canonical(selected) || active.size || comparisons.size) throw new Error('Comparison approval or operator selection changed');
    const approvals = account.db.transaction(() => {
      const ids = plan.trials.map(trial => account.approveResearch(chatId, profileConfig(config, trial.profile)).id);
      account.set(`native_experiment:${plan.experimentId}`, canonical({ schemaVersion: 1, chatId, planDigest: digest, approvals: ids }));
      account.event('native_experiment_approved', { experimentId: plan.experimentId, chatId, planDigest: digest, approvals: ids });
      return ids;
    }).immediate();
    const controller = new AbortController(), started = Promise.withResolvers<string>();
    const completion = Promise.resolve().then(() => executeExperiment(plan, undefined, {
      nativeResearch: { profileId: account.config.profileId, gateway, currentAccount: options.currentAccount }, browser: options.browser, signal: controller.signal,
      withActorSecrets: options.withActorSecrets, onStarted: id => { started.resolve(id); },
      claimTrial: (index, arm) => {
        if (canonical(selection(chatId)) !== canonical(selected)) throw new Error('Comparison operator selection changed');
        const approved = account.researchApproval(approvals[index]!);
        if (approved.chatId !== chatId || approved.claimed || approved.runId !== null || approved.configDigest !== sha256(canonical(arm))) throw new Error('Comparison trial approval changed or was consumed');
        account.claimResearch(approved.id);
        return { schemaVersion: 1, chatId, approvalId: approved.id, authProfileId: account.config.profileId, approvedConfigDigest: approved.configDigest };
      },
      onRunStarted: (index, runId) => { account.linkRun(approvals[index]!, runId); account.set(`workbench:last-research:${chatId}`, runId); },
    })).catch(error => { started.reject(error); throw error; }).finally(() => { comparisons.delete(plan.experimentId); });
    void started.promise.catch(() => {}); void completion.catch(() => {});
    const handle: ExperimentHandle = { experimentId: plan.experimentId, started: started.promise, completion };
    comparisons.set(plan.experimentId, { chatId, controller, handle });
    return handle;
  };
  const cancelExperiment = async (chatId: string, id: string): Promise<Record<string, unknown>> => {
    comparisonOwner(chatId, id);
    const current = comparisons.get(id);
    if (!current || current.chatId !== chatId) throw new Error('No active owned comparison');
    current.controller.abort(new Error('operator-cancelled'));
    return current.handle.completion;
  };
  return {
    model: Object.freeze({ propose }),
    proposalTool(): ToolDefinition<typeof proposalParameters> {
      const cards = [...programs.values()].map(program => ({ id: program.id, label: program.label, targets: program.config.targets,
        profiles: program.profiles, maxTargetRequests: program.config.maxRequests, maxSeconds: program.maxSeconds, modelBudget: program.modelBudget,
        engagement: program.config.engagement ? { id: program.config.engagement.id, revision: program.config.engagement.revision, attackPackIds: program.config.engagement.attackPackIds } : null }));
      return { name: 'propose_research', label: 'Propose controlled research',
        description: ['Propose only; this tool cannot approve or start traffic.',
          'proposal is JSON with programId, objective, profile and optional narrower targets/maxRequests/maxSeconds/modelBudget.',
          'Never include actors, credentials, checker recipes, witnesses, corpus paths, approvals or callbacks.',
          `Operator program cards: ${JSON.stringify(cards)}`].join('\n'),
        parameters: proposalParameters, approval: 'read', loadMode: 'essential',
        execute: async (_id, params, signal, _update, context) => {
          signal?.throwIfAborted();
          if (typeof params.proposal !== 'string' || Buffer.byteLength(params.proposal) > 16384) throw new Error('Bounded proposal JSON required');
          const result = propose(context.sessionManager.getSessionId(), JSON.parse(params.proposal));
          return { content: [{ type: 'text', text: JSON.stringify(result) }] };
        } };
    },
    operator: Object.freeze({ approve, start, resume, status, cancel, report, coverage, engagement: engagementStatus, engagementPortfolio, findings, compare, comparisonReport, cancelExperiment }),
    async close(): Promise<void> {
      const operations = [...active.values(), ...comparisons.values()];
      for (const current of operations) current.controller.abort(new Error('operator-host-closed'));
      const results = await Promise.allSettled(operations.map(current => current.handle.completion));
      const failures = results.filter((value): value is PromiseRejectedResult => value.status === 'rejected').map(value => value.reason);
      if (failures.length) throw new AggregateError(failures, 'Controlled research shutdown failed');
    },
  };
}
