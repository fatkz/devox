import assert from 'node:assert/strict';
import { Database } from 'bun:sqlite';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { initialChatConfig } from '../../src/chat-config';
import { bootstrapProfile } from '../../src/chat-entry';
import { ChatAccount } from '../../src/chat-store';
import { isolateProcess, newId, ROOT, sha256, STATE, writeExclusive, writeJson } from '../../src/paths';
import { startLab } from '../../src/lab';
import { createReviewedFixture } from '../helpers/h1-reviewed-fixture';
import { WorkbenchActorSecrets } from '../../src/workbench-actor-secrets';

isolateProcess();
const scenario = process.argv[2] ?? 'baseline';
const comparison = scenario.startsWith('compare');
if (!['baseline', 'rag', 'skill-rag', 'cancel-resume', 'compare', 'compare-cancel', 'compare-decline', 'compare-selection'].includes(scenario)) throw new Error('Unknown owned native research scenario');
const chat = initialChatConfig(join(ROOT, 'harness/workspaces', newId('native_research')));
chat.profileId = `test-${newId('profile').slice(8)}`;
chat.budget = { maxRequests: comparison ? 20 : 10, maxOutputTokens: 1024, maxTotalTokens: comparison ? 300000 : 100000 };
const account = new ChatAccount(chat);
bootstrapProfile(account);
const { AuthStorage, resolveCredentialIdentityKey } = await import('@oh-my-pi/pi-ai');
const { CodexGateway } = await import('../../src/codex-gateway');
const { modelHttpStream } = await import('../../src/model-http-stream');
const { createConversationalResearch } = await import('../../src/conversational-research');
const { parseConfig } = await import('../../src/config');
const { parseH1Config } = await import('../../src/h1-config');
const { verifyRun, runDirectory } = await import('../../src/report');
const { modelUsage } = await import('../../src/model-ledger');
const lab = startLab('vulnerable');
const actorSecretFile = join(account.dir, 'owned-actor-secrets.json');
writeExclusive(actorSecretFile, JSON.stringify({ schemaVersion: 1, programs: [{
  programId: lab.config.programId, origins: lab.config.targets.map(target => target.origin), values: lab.secrets,
}] }));
const actorSecrets = new WorkbenchActorSecrets(actorSecretFile);
const reference = comparison || scenario === 'rag' || scenario === 'skill-rag' ? createReviewedFixture() : undefined;
const auth = await AuthStorage.create(join(account.agentDir, 'auth.db'));
const fixtureAccount = 'owned_research_fixture_account';
const token = `e30.${Buffer.from(JSON.stringify({ 'https://api.openai.com/auth': { chatgpt_account_id: fixtureAccount } })).toString('base64url')}.owned-fixture`;
await auth.credentials.upsert('openai-codex', { type: 'oauth', access: token, refresh: 'owned-fixture-refresh',
  expires: Date.now() + 3600000, accountId: fixtureAccount, email: 'owned-research@example.invalid' });
const credential = auth.credentials.getOAuth('openai-codex');
assert(credential);
const identityKey = resolveCredentialIdentityKey('openai-codex', credential);
assert(identityKey);
const currentAccount = { identityKey, accountId: fixtureAccount };
const historyDirectory = join(account.agentDir, 'workbench', sha256(chat.workspace), 'epochs', '5ca8c43e-c5f3-481b-94eb-58b39611113b', 'sessions');
account.admitHistoryScope(historyDirectory, () => {
  if (account.get('generation') !== String(account.generation)) throw new Error('Owned native conversation generation retired');
});
account.recordSession('operator', join(historyDirectory, 'operator.jsonl'), chat.workspace);
const profile = comparison ? 'skill-rag' : scenario === 'cancel-resume' ? 'baseline' : scenario as 'baseline' | 'rag' | 'skill-rag';
const referencePin = reference?.admit(profile === 'skill-rag' ? [reference.method.methodId] : undefined);
const config = parseConfig({ ...lab.config, profile, cases: [lab.config.cases[0]],
  targets: lab.config.targets.map(target => ({ ...target, methods: ['GET', 'HEAD'] })),
  rate: { globalRps: 1000, perHostRps: 1000 },
  ...(reference && referencePin ? { hackerone: parseH1Config({ directory: join(reference.root, 'cache'), reportIds: ['111'],
    bodyAccess: 'private-reference', exclusive: true, reviewedBundle: referencePin,
    ...(profile === 'skill-rag' ? { methodIds: [reference.method.methodId] } : {}) }) } : {}),
  engagement: { schemaVersion: 1, id: "owned-lab-blackbox", revision: "1",
    attackPackIds: ["bola", "bfla", "bopla", "authentication", "session", "business-logic", "graphql-authorization", "path-traversal"],
    technologyHints: ["synthetic", "rest", "json"], maxUnits: 64,
    evidence: { schemaVersion: 1, mode: "required-after-functional-observation", knowledgeLimit: 2, hackeroneLimit: 2, maxRouteBytes: 8192 } },
  skillIds: [], model: undefined });
let physical = 0, turn = 0, hold = scenario === 'cancel-resume' || scenario === 'compare-cancel', freshInputs = 0;
let beforeObservation = false;
const providerEntered = Promise.withResolvers<void>();
const runDirs: string[] = [];
const experimentDirs: string[] = [];
let selectedModel = 'gpt-6.1-sol';
function record(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function outputs(body: Record<string, unknown>): Record<string, unknown>[] {
  const result: Record<string, unknown>[] = [];
  for (const item of Array.isArray(body.input) ? body.input : []) {
    if (!record(item) || item.type !== 'function_call_output') continue;
    const text = typeof item.output === 'string' ? item.output : undefined;
    if (!text) continue;
    try { const value: unknown = JSON.parse(text); if (record(value)) result.push(value); } catch {}
  }
  return result;
}
function wire(item: Record<string, unknown>, index: number): string {
  const response = `resp_owned_${index}`;
  const events: Record<string, unknown>[] = [{ type: 'response.created', response: { id: response, status: 'in_progress', output: [] } }];
  if (item.type === 'function_call') events.push(
    { type: 'response.output_item.added', output_index: 0, item: { ...item, arguments: '' } },
    { type: 'response.function_call_arguments.delta', item_id: item.id, output_index: 0, delta: item.arguments },
    { type: 'response.function_call_arguments.done', item_id: item.id, output_index: 0, arguments: item.arguments },
    { type: 'response.output_item.done', output_index: 0, item });
  else events.push(
    { type: 'response.output_item.added', output_index: 0, item: { ...item, status: 'in_progress', content: [] } },
    { type: 'response.content_part.added', item_id: item.id, output_index: 0, content_index: 0, part: { type: 'output_text', text: '', annotations: [] } },
    { type: 'response.output_text.delta', item_id: item.id, output_index: 0, content_index: 0, delta: 'Owned controlled research finished.' },
    { type: 'response.output_text.done', item_id: item.id, output_index: 0, content_index: 0, text: 'Owned controlled research finished.' },
    { type: 'response.output_item.done', output_index: 0, item });
  events.push({ type: 'response.completed', response: { id: response, status: 'completed', output: [item], usage: { input_tokens: 20, output_tokens: 10 } } });
  return events.map(event => `data: ${JSON.stringify(event)}\n\n`).join('');
}
function call(name: string, args: unknown, index: number) {
  return { type: 'function_call', id: `fc_owned_${index}`, call_id: `call_owned_${index}`, name, arguments: JSON.stringify(args), status: 'completed' };
}
const provider = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) {
  assert.equal(new URL(request.url).pathname, '/responses');
  const body: unknown = await request.json(); assert(record(body));
  physical++; providerEntered.resolve();
  if (hold) return new Response(new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(new TextEncoder().encode(': owned pending response\n\n')); } }), { headers: { 'content-type': 'text/event-stream' } });
  const index = ++turn, seen = outputs(body);
  if (index === 1) assert(!seen.some(value => typeof value.receiptId === 'string'), 'Fresh native research inherited previous tool messages');
  const referenceFlow = profile !== 'baseline';
  const requestIndex = referenceFlow ? 2 : 1, proposalIndex = referenceFlow ? 3 : 2;
  let item: Record<string, unknown>;
  if (comparison) {
    const observed = seen.find(value => typeof value.receiptId === 'string' && value.actor === 'b' && value.path === '/objects/a');
    if (!seen.length) {
      freshInputs++;
      item = call('target_request', { target: 'lab', actor: 'b', path: '/objects/a', method: 'GET' }, index);
    } else if (seen.some(value => typeof value.candidateId === 'string')) {
      item = { type: 'message', id: `msg_owned_${index}`, role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'Owned controlled research finished.', annotations: [] }] };
    } else {
      assert(observed);
      item = call('propose_finding', { vulnClass: 'IDOR/BOLA', target: 'lab', actor: 'b', path: '/objects/a', receiptIds: [observed.receiptId], description: 'A different owned actor read the private owned record.' }, index);
    }
  } else if (referenceFlow && index === 1) item = call('search_hackerone_reports', { query: 'synthetic', limit: 1 }, index);
  else if (index === requestIndex) {
    if (referenceFlow) beforeObservation = seen.some(value => value.status === 'observe_target_first');
    item = call('target_request', { target: 'lab', actor: 'b', path: '/objects/a', method: 'GET' }, index);
  } else if (index === proposalIndex) {
    const observed = seen.find(value => typeof value.receiptId === 'string' && value.actor === 'b' && value.path === '/objects/a');
    assert(observed, `Native loop did not return the real target observation: ${JSON.stringify(seen.map(value => ({ keys: Object.keys(value).sort(), status: value.status ?? null, error: value.error ?? null, receiptId: value.receiptId ?? null })))}`);
    item = call('propose_finding', { vulnClass: 'IDOR/BOLA', target: 'lab', actor: 'b', path: '/objects/a',
      receiptIds: [observed.receiptId], description: 'A different owned actor read the private owned record.' }, index);
  } else item = { type: 'message', id: `msg_owned_${index}`, role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'Owned controlled research finished.', annotations: [] }] };
  return new Response(wire(item, physical), { headers: { 'content-type': 'text/event-stream' } });
} });
const gateway = new CodexGateway({ config: chat, ledger: account.ledger, event: (kind, data) => account.event(kind, data) },
  { fixtureTransport: request => modelHttpStream({ ...request, url: new URL('/responses', provider.url) }) });
const uninstall = gateway.install();
let reviews = 0;
const runtime = createConversationalResearch({ account, gateway,
  programs: [{ id: 'owned', label: 'Owned HTTP and native provider fixture', config, profiles: comparison ? ['baseline', 'rag', 'skill-rag'] : [profile], maxSeconds: 120,
    modelBudget: { maxRequests: profile === 'baseline' ? 4 : 6, maxOutputTokens: 1024, maxTotalTokens: 100000 } }],
  currentModel: () => ({ provider: 'openai-codex', id: selectedModel }), currentAccount: () => currentAccount,
  withActorSecrets: (config, operation) => actorSecrets.withSecrets(config, operation),
  review: async review => { reviews++; return { approved: true, digest: review.digest }; },
  reviewExperiment: async review => {
    reviews++;
    if (scenario === 'compare-decline') return { approved: false };
    if (scenario === 'compare-selection') selectedModel = 'changed-owned-model';
    return { approved: true, digest: review.digest };
  } });
try {
  if (comparison) await exerciseComparison();
  else {
  const proposal = runtime.model.propose('operator', { programId: 'owned', objective: 'Assess the explicitly owned private-object boundary.', profile });
  assert.equal(reviews, 0); assert.equal(lab.requests.length, 0); assert.equal(physical, 0);
  const approval = await runtime.operator.approve('operator', proposal.proposalId); assert(approval);
  assert.equal(lab.requests.length, 0); assert.equal(physical, 0);
  const handle = runtime.operator.start('operator', approval.id), runId = await handle.started;
  runDirs.push(runDirectory(runId));
  assert.throws(() => runtime.operator.start('operator', approval.id));
  let result: Record<string, unknown>;
  if (scenario === 'cancel-resume') {
    await Promise.race([providerEntered.promise, handle.completion.then(result => {
      throw new Error(`Owned run ended before physical provider admission: ${JSON.stringify({ status: result.status, failure: result.failure })}`);
    })]);
    const running = await runtime.operator.status('operator', runId);
    assert.equal(running.verifiedReportAvailable, false);
    runtime.operator.cancel('operator', runId);
    const cancelled = await handle.completion;
    assert.equal(cancelled.status, 'partial');
    const first = verifyRun(runId); assert(record(first.modelUsage));
    assert(Number(first.modelUsage.heldReservationTokens) > 0);
    hold = false; turn = 0;
    const resumed = await runtime.operator.resume('operator', runId);
    assert.equal(await resumed.started, runId);
    result = await resumed.completion;
    assert.equal(physical, 4);
    assert.equal(reviews, 2);
  } else result = await handle.completion;
  if (result.status === 'failed') {
    const diagnostic = new Database(join(runDirectory(runId), 'run.sqlite'), { readonly: true });
    try {
      const ready = diagnostic.query<{ data: string }, []>("SELECT data FROM events WHERE kind='omp_session_ready' ORDER BY seq DESC LIMIT 1").get();
      const sessionFile: unknown = ready ? JSON.parse(ready.data).sessionFile : undefined;
      if (typeof sessionFile === 'string' && sessionFile.startsWith(runDirectory(runId) + '/') && existsSync(sessionFile)) {
        const failures = readFileSync(sessionFile, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line)).flatMap(entry => {
          const message: unknown = entry.message;
          return record(message) && message.role === 'assistant' && typeof message.errorMessage === 'string' ? [message.errorMessage.slice(0, 4000)] : [];
        });
        let safe = JSON.stringify({ physical, nativeAssistantErrors: failures });
        for (const secret of [token, 'owned-fixture-refresh', ...Object.values(lab.secrets)]) safe = safe.replaceAll(secret, '[owned-fixture-secret]');
        console.error('OWNED_NATIVE_RESEARCH_DIAGNOSTIC ' + safe);
      }
    } finally { diagnostic.close(); }
  }
  assert.equal(result.status, scenario === 'cancel-resume' ? 'partial' : 'completed', JSON.stringify({ status: result.status, failure: result.failure }));
  let verified = verifyRun(runId);
  assert.equal(verified.eventSealVerified, true); assert.equal(verified.recordsSealVerified, true);
  assert(Array.isArray(verified.accepted) && verified.accepted.length === 1);
  const local = new Database(join(runDirectory(runId), 'run.sqlite'), { readonly: true });
  try { assert.equal((local.query('SELECT COUNT(*) AS n FROM model_attempts').get() as { n: number }).n, 0); }
  finally { local.close(); }
  assert(record(verified.modelUsageAuthority) && verified.modelUsageAuthority.verified === true);
  assert(record(verified.modelUsage)); assert.equal(verified.modelUsage.admittedAttempts, physical);
  assert.equal(modelUsage(account.db).admittedAttempts, physical);
  assert.equal(verified.modelUsage.totalCostUsd, null);
  if (referenceFlowExpected()) {
    assert(beforeObservation, 'H1 retrieval bypassed observe-target-first');
    assert(record(verified.h1ReferenceEvidence)); assert.equal(verified.h1ReferenceEvidence.availableReadsVerified, 0);
    assert(record(verified.engagement)); assert(record(verified.engagement.summary));
    const routedReads = verified.engagement.summary.verifiedRoutedHackeroneReads;
    assert.equal(verified.h1ReferenceEvidence.engagementRoutedAvailableReadsVerified, 1, JSON.stringify({ h1: verified.h1ReferenceEvidence, engagement: verified.engagement.summary, routes: verified.engagement.routes }));
    assert.equal(routedReads, 1, JSON.stringify({ h1: verified.h1ReferenceEvidence, engagement: verified.engagement.summary, routes: verified.engagement.routes }));
  }
  const portfolio = await runtime.operator.engagementPortfolio('operator', 'owned-lab-blackbox');
  assert(Array.isArray(portfolio.runs) && portfolio.runs.length === 1);
  assert(Array.isArray(portfolio.reportableFindings) && portfolio.reportableFindings.length === 1);
  assert(auth.credentials.hasOAuth('openai-codex'), 'Research close disposed or removed the caller-owned private authentication');
  assert(Object.keys(lab.secrets).every(reference => process.env[reference] === undefined), 'Native actor-secret lease leaked after run completion');
  await runtime.close(); await auth.dispose(); account.close(); rmSync(account.dir, { recursive: true, force: true });
  verified = verifyRun(runId);
  assert(record(verified.modelUsageAuthority) && verified.modelUsageAuthority.verified === true, 'Portable report depended on the live chat authority');
  console.log('OWNED_NATIVE_RESEARCH_RESULT ' + JSON.stringify({ provenance: 'owned-native-provider-and-http-fixture', realProviderInference: false,
    scenario, status: verified.status, physicalAttempts: physical, privateReferenceReads: referenceFlowExpected() ? 1 : 0,
    independentConfirmedFindings: 1, portableAuthorityExportVerified: true, runLocalModelRows: 0, systemGateS: false }));
  }
} finally {
  const errors: unknown[] = [];
  try { await runtime.close(); } catch (error) { errors.push(error); }
  try { actorSecrets.close(); } catch (error) { errors.push(error); }
  uninstall(); provider.stop(true); lab.stop();
  try { await auth.dispose(); } catch (error) { errors.push(error); }
  account.close(); reference?.cleanup();
  const trafficPath = join(STATE, 'traffic.sqlite');
  if (existsSync(trafficPath)) {
    const traffic = new Database(trafficPath);
    try { traffic.query('DELETE FROM dispatches WHERE program=?').run(config.programId); traffic.query('DELETE FROM policies WHERE program=?').run(config.programId); }
    finally { traffic.close(); }
  }
  process.chdir(ROOT);
  for (const path of [...runDirs, ...experimentDirs, account.dir, chat.workspace]) rmSync(path, { recursive: true, force: true });
  if (errors.length) throw new AggregateError(errors, 'Owned native fixture cleanup failed');
}
function referenceFlowExpected(): boolean { return profile === 'rag' || profile === 'skill-rag'; }

async function exerciseComparison(): Promise<void> {
  const { experimentDirectory, experimentReport } = await import('../../src/experiment');
  const value = { programId: 'owned', objective: 'Assess the explicitly owned private-object boundary.' };
  if (scenario === 'compare-selection') {
    await assert.rejects(() => runtime.operator.compare('operator', value, 1), /selection changed/);
    assert.equal(physical, 0);
    assert.equal(lab.requests.length, 0);
    assert.equal((account.db.query('SELECT COUNT(*) AS n FROM research_approvals').get() as { n: number }).n, 0);
    console.log('OWNED_NATIVE_COMPARISON_RESULT ' + JSON.stringify({ scenario, outcome: 'selection-rejected', realProviderInference: false, systemGateS: false }));
    return;
  }

  const handle = await runtime.operator.compare('operator', value, 1);
  assert.equal(reviews, 1);
  if (scenario === 'compare-decline') {
    assert.equal(handle, null);
    assert.equal(physical, 0);
    assert.equal(lab.requests.length, 0);
    assert.equal((account.db.query('SELECT COUNT(*) AS n FROM research_approvals').get() as { n: number }).n, 0);
    console.log('OWNED_NATIVE_COMPARISON_RESULT ' + JSON.stringify({ scenario, outcome: 'declined', realProviderInference: false, systemGateS: false }));
    return;
  }

  assert(handle);
  assert.equal(await handle.started, handle.experimentId);
  experimentDirs.push(experimentDirectory(handle.experimentId));
  if (scenario === 'compare-cancel') {
    await Promise.race([providerEntered.promise, handle.completion.then(result => {
      throw new Error(`Comparison ended before owned provider admission: ${JSON.stringify(result)}`);
    })]);
    await runtime.operator.cancelExperiment('operator', handle.experimentId);
  }
  const result = await handle.completion;
  assert.equal(result.executionSource, 'injected-host-test-driver');
  assert(Array.isArray(result.trials));
  const reports: Record<string, unknown>[] = [];
  const approvals = new Set<string>(), sessions = new Set<string>();
  for (const trial of result.trials) {
    assert(record(trial));
    if (typeof trial.runId !== 'string') continue;
    const dir = runDirectory(trial.runId);
    runDirs.push(dir);
    const report = verifyRun(trial.runId);
    reports.push(report);
    assert.equal(report.eventSealVerified, true);
    assert.equal(report.recordsSealVerified, true);
    assert.equal(report.modelTransportSource, 'injected-native-codex-fixture');
    assert(record(report.conversation));
    assert.equal(typeof report.conversation.approvalId, 'string');
    approvals.add(String(report.conversation.approvalId));
    assert.throws(() => account.claimResearch(String(report.conversation.approvalId)), /already consumed/);
    const db = new Database(join(dir, 'run.sqlite'), { readonly: true });
    try {
      assert.equal((db.query('SELECT COUNT(*) AS n FROM model_attempts').get() as { n: number }).n, 0);
      const row = db.query("SELECT data FROM events WHERE kind='omp_session_ready'").get() as { data: string } | null;
      if (row) sessions.add(String(JSON.parse(row.data).sessionFile));
    } finally { db.close(); }
    assert(record(report.modelUsageAuthority));
    assert.equal(report.modelUsageAuthority.verified, true);
    assert(record(report.modelUsage));
    assert.equal(report.modelUsage.totalCostUsd, null);
  }

  if (scenario === 'compare-cancel') {
    assert.equal(result.state, 'stopped');
    assert.equal(physical, 1);
    assert.equal(reports.length, 1);
    assert(record(reports[0]!.modelUsage));
    assert(Number(reports[0]!.modelUsage.heldReservationTokens) > 0);
    assert.deepEqual(result.trials.slice(1).map(value => { assert(record(value)); return value.state; }), ['pending', 'pending']);
  } else {
    assert.equal(result.status, 'completed');
    assert.equal(result.state, 'finished');
    assert.equal(reports.length, 3);
    assert.equal(approvals.size, 3);
    assert.equal(sessions.size, 3);
    assert.equal(freshInputs, 3);
    assert.equal(physical, 9);
    assert.deepEqual(reports.map(report => report.profile), ['baseline', 'rag', 'skill-rag']);
    assert(reports.every(report => Array.isArray(report.accepted) && report.accepted.length === 1));
    const path = join(experimentDirectory(handle.experimentId), 'results.json');
    const progress = JSON.parse(readFileSync(path, 'utf8'));
    writeJson(path, { ...progress, executionSource: 'configured-model' });
    const forged = experimentReport(handle.experimentId);
    assert(Array.isArray(forged.trials));
    assert(forged.trials.every(value => record(value) && value.usableForComparison === false));
    writeJson(path, progress);
  }
  assert.equal(modelUsage(account.db).admittedAttempts, physical);
  assert(Object.keys(lab.secrets).every(name => process.env[name] === undefined));
  await runtime.close();
  await auth.dispose();
  account.close();
  rmSync(account.dir, { recursive: true, force: true });
  const portable = experimentReport(handle.experimentId);
  assert.equal(portable.executionSource, 'injected-host-test-driver');
  console.log('OWNED_NATIVE_COMPARISON_RESULT ' + JSON.stringify({ scenario,
    outcome: scenario === 'compare-cancel' ? 'cancelled' : 'completed',
    executionSource: portable.executionSource, physicalAttempts: physical,
    realProviderInference: false, systemGateS: false }));
}
