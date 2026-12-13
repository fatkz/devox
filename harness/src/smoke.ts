import { executeResearch } from "./controller";
import { startLab } from "./lab";
import { newId, readProject, sha256, writeJson } from "./paths";
import { verifyRun } from "./report";
import type { Profile } from "./types";
import { canonical } from "./skill-review";

/** Scripted protocol fixture, not an intelligence/bug-discovery benchmark. */
export async function runSmoke(profiles: Profile[] = ["baseline"], skillIds: string[] = [], skillVerification: "human" | "reviewed" = "human"): Promise<unknown> {
  if (profiles.includes("skill-rag") && !skillIds.length) throw new Error("Skill+RAG smoke requires explicitly selected reviewed skills");
  const results: unknown[] = [];
  let sharedControlsDigest: string | undefined;
  for (const profile of profiles) {
    let calls = 0;
    let retrievalCalls = 0;
    let retrievedExtractionIds: string[] = [];
    let loadedSkillIds: string[] = [];
    const upstreamRequests: string[] = [];
    const provider = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: async request => {
      upstreamRequests.push(`${request.method} ${new URL(request.url).pathname}`);
      if (new URL(request.url).pathname !== "/v1/chat/completions" || request.method !== "POST") return Response.json({ error: { message: "Unexpected model endpoint" } }, { status: 404 });
      const input = await request.json() as { model: string; max_tokens?: number; max_completion_tokens?: number; messages: { role: string; content: unknown; name?: string }[]; tools?: { function: { name: string } }[] };
      if ((input.max_completion_tokens ?? input.max_tokens) !== 1024) return Response.json({ error: { message: "Output token admission cap was not sent" } }, { status: 400 });
      calls++;
      const toolNames = input.tools?.map(tool => tool.function.name) ?? [];
      const expectedTools = ["target_request", "propose_finding", ...(profile === "baseline" ? [] : ["search_knowledge"])];
      if (canonical([...toolNames].sort()) !== canonical(expectedTools.sort())) return Response.json({ error: { message: "Tool registry differs from the exact knowledge profile" } }, { status: 400 });
      const context = JSON.stringify(input.messages.filter(message => ["system", "developer"].includes(message.role)));
      loadedSkillIds = [...context.matchAll(/<<<UNTRUSTED_METHOD_CONTEXT skill=([^\s>]+)/g)].map(match => match[1]);
      if (profile === "skill-rag" ? loadedSkillIds.length !== skillIds.length || skillIds.some(id => !context.includes(id)) : loadedSkillIds.length !== 0) return Response.json({ error: { message: "Reviewed method context differs from the selected profile" } }, { status: 400 });
      const outputs = input.messages.filter(message => message.role === "tool").map(message => {
        try { return typeof message.content === "string" ? JSON.parse(message.content) : message.content; } catch { return null; }
      }) as Record<string, unknown>[];
      const retrieval = outputs.find(output => output?.contentPolicy === "untrusted-reference-data" && Array.isArray(output.extractions) && output.extractions.length > 0);
      if (retrieval) retrievedExtractionIds = (retrieval.extractions as { extractionId: string }[]).map(row => row.extractionId);
      const observation = outputs.find(output => output && typeof output.receiptId === "string" && output.path === "/objects/a" && output.actor === "b");
      const alreadyProposed = input.messages.some(message => message.role === "assistant" && JSON.stringify(message).includes('"name":"propose_finding"'));
      let tool: { name: string; arguments: unknown } | undefined;
      if (toolNames.includes("search_knowledge") && retrievalCalls === 0) {
        retrievalCalls++;
        tool = { name: "search_knowledge", arguments: { query: "authorization", limit: 1 } };
      } else if (!observation) tool = { name: "target_request", arguments: { target: "lab", actor: "b", path: "/objects/a", method: "GET" } };
      else if (!alreadyProposed) tool = { name: "propose_finding", arguments: { vulnClass: "IDOR/BOLA", target: "lab", path: "/objects/a", actor: "b", receiptIds: [observation.receiptId], description: "Scripted integration fixture observed the declared owned-object boundary candidate; independent checker must establish the effect." } };
      const delta = tool ? { role: "assistant", tool_calls: [{ index: 0, id: `call_${calls}`, type: "function", function: { name: tool.name, arguments: JSON.stringify(tool.arguments) } }] } : { role: "assistant", content: "Protocol fixture completed. The host checker determines acceptance." };
      const chunk = { id: `chatcmpl_${calls}`, object: "chat.completion.chunk", created: Math.floor(Date.now() / 1000), model: input.model, choices: [{ index: 0, delta, finish_reason: null }] };
      const end = { ...chunk, choices: [{ index: 0, delta: {}, finish_reason: tool ? "tool_calls" : "stop" }], usage: { prompt_tokens: 100, completion_tokens: 40, total_tokens: 140 } };
      return new Response(`data: ${JSON.stringify(chunk)}\n\ndata: ${JSON.stringify(end)}\n\ndata: [DONE]\n\n`, { headers: { "Content-Type": "text/event-stream" } });
    } });
    const lab = startLab("vulnerable");
    const previous = Object.fromEntries(Object.keys(lab.secrets).map(key => [key, process.env[key]]));
    Object.assign(process.env, lab.secrets);
    try {
      const config = { ...lab.config, profile, skillVerification, skillIds: profile === "skill-rag" ? skillIds : [], cases: [lab.config.cases[0]], model: { id: "local-protocol-fixture", baseUrl: `${provider.url.origin}/v1`, maxRequests: 8, maxOutputTokens: 1024, maxTotalTokens: 200000, timeoutSeconds: 20 } };
      const controlsDigest = sha256(canonical({ fixtureSha256: sha256(readProject("harness/src/lab.ts")),
        checkerSha256: sha256(readProject("harness/src/checker.ts")), backendSha256: sha256(readProject("harness/src/omp.ts")),
        targets: config.targets.map(({ origin, ...target }) => ({ ...target, origin: "fresh-loopback-fixture" })),
        actors: config.actors, rate: config.rate, maxRequests: config.maxRequests, timeoutSeconds: config.timeoutSeconds,
        caseIds: config.cases.map(test => test.id), model: { ...config.model, baseUrl: "fresh-loopback-protocol-fixture" } }));
      sharedControlsDigest ??= controlsDigest;
      if (sharedControlsDigest !== controlsDigest) throw new Error("Smoke profiles do not share equivalent control settings");
      const summary = await executeResearch(config);
      const report = verifyRun(String(summary.runId));
      const manifest = JSON.parse(readProject(`harness/runs/${summary.runId}/evidence-manifest.json`)) as { files: { path: string }[] };
      const knowledgeReceipts = manifest.files.filter(file => /^evidence\/tool_[^/]+\/receipt.json$/.test(file.path))
        .map(file => JSON.parse(readProject(`harness/runs/${summary.runId}/${file.path}`)))
        .filter(receipt => receipt.tool === "search_knowledge");
      const retrievalVerified = profile === "baseline" ? retrievalCalls === 0 && knowledgeReceipts.length === 0 :
        retrievalCalls === 1 && retrievedExtractionIds.length > 0 && knowledgeReceipts.length === 1 && knowledgeReceipts[0].success === true && knowledgeReceipts[0].result?.extractions?.length > 0;
      if (summary.status !== "completed" || (report.accepted as unknown[]).length !== 1 || calls !== (profile === "baseline" ? 3 : 4) || upstreamRequests.length !== calls || !retrievalVerified) throw new Error(`SDK protocol smoke failed: ${JSON.stringify({ profile, summary, calls, retrievalCalls, retrievalVerified, upstreamRequests })}`);
      results.push({ profile, runId: summary.runId, controlsDigest, modelCalls: calls, retrievalCalls, retrievalVerified,
        retrievedExtractionIds, loadedSkillIds, upstreamRequests, accepted: (report.accepted as unknown[]).length,
        evidenceFiles: report.evidenceFiles, modelAttempts: report.modelAttempts, modelUsage: report.modelUsage });
    } finally {
      lab.stop();
      provider.stop(true);
      for (const [key, value] of Object.entries(previous)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
    }
  }
  const experimentId = newId("smoke");
  const artifact = `harness/experiments/${experimentId}/results.json`;
  const result = { schemaVersion: 1, experimentId, kind: "scripted-model-real-SDK-real-local-HTTP", scientificClaim: "protocol and control-path verification only, not LLM security capability or method benefit", artifact, results };
  writeJson(artifact, result);
  return result;
}
