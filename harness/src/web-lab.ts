import { randomBytes } from "node:crypto";
import type { BrowserCaseSpec } from "./browser-research-types";
import type { RunConfig } from "./types";

export type WebLabMode = "vulnerable" | "fixed" | "reflected";
function escapeHtml(value: string): string { return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;"); }
export function startWebLab(mode: WebLabMode = "fixed") {
  const token = randomBytes(24).toString("hex"), suffix = randomBytes(8).toString("hex").toUpperCase(), tokenEnv = `HARNESS_ACTOR_WEB_${suffix}`;
  const requests: { path: string; method: string; authenticated: boolean; body: string }[] = [];
  let outsideHits = 0, mutationHits = 0;
  const slowStarted = Promise.withResolvers<void>(), releaseSlow = Promise.withResolvers<void>();
  const outside = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => { outsideHits++; return new Response("outside-owned-scope-sentinel"); } });
  const page = (body: string, status = 200) => new Response(`<!doctype html><html><head><title>Owned browser research lab</title></head><body><main id="content">${body}</main><script src="/assets/runtime.js"></script></body></html>`, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: async request => {
    const url = new URL(request.url), authenticated = request.headers.get("authorization") === `Bearer ${token}`;
    requests.push({ path: url.pathname, method: request.method, authenticated, body: ["GET", "HEAD"].includes(request.method) ? "" : await request.text() });
    if (request.method === "HEAD") return new Response(null, { status: 405, headers: { Allow: "GET" } });
    if (url.pathname === "/whoami") return Response.json(authenticated ? { id: "owned-web-user", tenant: "owned-web-tenant", role: "member" } : { error: "unauthenticated" }, { status: authenticated ? 200 : 401 });
    if (url.pathname === "/favicon.ico") return new Response(null, { status: 204 });
    if (url.pathname === "/assets/runtime.js") return new Response("fetch('/assets/probe.bin').then(r=>r.arrayBuffer()).then(()=>document.documentElement.setAttribute('data-lab-loaded','yes'));", { headers: { "Content-Type": "application/javascript", "Cache-Control": "no-store" } });
    if (url.pathname === "/assets/probe.bin") return new Response(new Uint8Array([0, 255, 128, 1, 2, 3]), { headers: { "Content-Type": "application/octet-stream", "Cache-Control": "no-store" } });
    if (!authenticated) return page("Owned account required", 401);
    const payload = url.searchParams.get("q") ?? "";
    if (url.pathname === "/") return page('<h1>Owned search</h1><a href="/search">Search</a>');
    if (url.pathname === "/search") return page(mode === "vulnerable" ? payload : mode === "reflected" ? `<pre>${escapeHtml(payload)}</pre>` : `<p>${escapeHtml(payload)}</p>`);
    if (url.pathname === "/controls/execute") return page(payload);
    if (url.pathname === "/controls/fixed") return page(escapeHtml(payload));
    if (url.pathname === "/controls/negative") return page("No user input is rendered");
    if (url.pathname === "/redirect-in") return new Response(null, { status: 302, headers: { Location: "/search" } });
    if (url.pathname === "/redirect-out") return new Response(null, { status: 302, headers: { Location: `${outside.url.origin}/redirect-destination` } });
    if (url.pathname === "/scope") return page(`<img src="${outside.url.origin}/pixel"><script>fetch('/redirect-out').catch(()=>{})</script>`);
    if (url.pathname === "/unsafe-method") return page("<script>fetch('/mutation',{method:'POST',headers:{'Content-Type':'text/plain'},body:'must-not-dispatch'}).catch(()=>{})</script>");
    if (url.pathname === "/mutation") { mutationHits++; return page("Unexpected mutation dispatch"); }
    if (url.pathname === "/unsupported") return page("<script>try{new Worker('/worker.js')}catch{}</script>");
    if (url.pathname === "/tamper-builtins") return page("<script>window.eval=()=>({executed:true});JSON.stringify=()=>'{\"executed\":true}'</script>" + `<pre>${escapeHtml(payload)}</pre>`);
    if (url.pathname === "/large") return page("owned text ".repeat(20000));
    if (url.pathname === "/denied") return page("Actual target denial", 403);
    if (url.pathname === "/target-error") return page("Actual target error", 500);
    if (url.pathname === "/slow") { slowStarted.resolve(); await releaseSlow.promise; return page("late owned response"); }
    return page("Not found", 404);
  } });
  const request = (path: string) => ({ target: "web-lab", actor: "web", path, method: "GET" });
  const test: BrowserCaseSpec = {
    kind: "browser-execution", id: "owned-search-script-execution", vulnClass: "XSS", invariant: "Search input must not become executing JavaScript", matchPath: "/search", probe: request("/search"),
    browser: { schemaVersion: 1, parameter: "q", settleMs: 100, probeStatus: [200], positive: [{ name: "owned-executable-control", request: request("/controls/execute"), expectStatus: [200] }], fixed: [{ name: "owned-escaped-control", request: request("/controls/fixed"), expectStatus: [200] }], negative: [{ name: "owned-input-ignored-control", request: request("/controls/negative"), expectStatus: [200] }] },
  };
  const config: RunConfig & { cases: BrowserCaseSpec[] } = {
    schemaVersion: 1, programId: `web-lab-${randomBytes(12).toString("hex")}`, profile: "baseline", objective: "Assess the owned search page using only admitted target observations",
    targets: [{ id: "web-lab", origin: server.url.origin, pathPrefixes: ["/"], methods: ["GET", "HEAD"], allowLocal: true }],
    actors: [{ id: "web", userId: "owned-web-user", tenantId: "owned-web-tenant", role: "member", tokenEnv, identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } }],
    cases: [test], browser: { schemaVersion: 1 }, rate: { globalRps: 100, perHostRps: 100 }, maxRequests: 400, timeoutSeconds: 5, knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [],
  };
  return { config, secrets: { [tokenEnv]: token }, requests, outsideHits: () => outsideHits, mutationHits: () => mutationHits, slowStarted: slowStarted.promise, stop: () => { releaseSlow.resolve(); server.stop(true); outside.stop(true); } };
}
