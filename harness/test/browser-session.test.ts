import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createBrowserSession, type BrowserRequest, type BrowserResponse, type BrowserSession, type BrowserSessionOptions } from "../src/browser-session";

const sessions: BrowserSession[] = [];
const directories: string[] = [];
const servers: Server[] = [];
afterEach(async () => {
  for (const session of sessions.splice(0)) await session.close();
  for (const server of servers.splice(0)) { server.closeAllConnections(); server.close(); }
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});
function directory(): string {
  const path = mkdtempSync(join(realpathSync(process.platform === "linux" ? "/var/tmp" : tmpdir()), "browser-contained-test-"));
  directories.push(path);
  return path;
}
async function listen(server: Server): Promise<string> {
  servers.push(server);
  const ready = Promise.withResolvers<void>();
  server.once("error", ready.reject);
  server.listen(0, "127.0.0.1", ready.resolve);
  await ready.promise;
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing owned fixture address");
  return `http://127.0.0.1:${address.port}`;
}
function escapeHtml(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}
interface Fixture {
  origin: string;
  outside: string;
  attempts: BrowserRequest[];
  receipts: Set<string>;
  targetHits: string[];
  outsideHits(): number;
  request(request: BrowserRequest, signal: AbortSignal): Promise<BrowserResponse>;
}
async function fixture(): Promise<Fixture> {
  let outsideHits = 0;
  const outside = await listen(createServer((_request, response) => { outsideHits++; response.end("OUTSIDE-SHOULD-NOT-BE-READ"); }));
  const targetHits: string[] = [];
  const origin = await listen(createServer(async (request, response) => {
    const url = new URL(request.url!, "http://fixture.invalid");
    targetHits.push(url.pathname);
    const payload = url.searchParams.get("payload") ?? "";
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    response.setHeader("Cache-Control", "no-store");
    if (url.pathname === "/vulnerable") response.end(`<title>owned execution fixture</title><main id="output">before</main>${payload}`);
    else if (url.pathname === "/fixed") response.end(`<title>fixed fixture</title><main id="output">${escapeHtml(payload)}</main>`);
    else if (url.pathname === "/negative") response.end("<title>negative fixture</title><main id=output>No injected input was rendered</main>");
    else if (url.pathname === "/scope") response.end(`<main>scope controls</main><img src="${outside}/pixel"><script>fetch('/redirect-out').catch(()=>{});</script>`);
    else if (url.pathname === "/redirect-out") { response.writeHead(302, { Location: `${outside}/redirect-destination` }); response.end(); }
    else if (url.pathname === "/redirect-in") { response.writeHead(302, { Location: "/negative" }); response.end(); }
    else if (url.pathname === "/background") response.end(`<main>unsupported transports</main><script>
      try { new WebSocket('${outside.replace('http:', 'ws:')}/socket'); } catch {}
      try { navigator.serviceWorker.register('/service-worker.js'); } catch {}
      try { new Worker('/worker.js'); } catch {}
      </script>`);
    else if (url.pathname === "/frame") response.end('<main>parent</main><iframe src="/frame-child"></iframe>');
    else if (url.pathname === "/frame-child") response.end('<p id=child>child</p><script>parent.frameExecuted = document.getElementById("child").textContent;</script>');
    else if (url.pathname === "/large") response.end(`<main>${"owned text ".repeat(3000)}</main>`);
    else if (url.pathname === "/echo") {
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      response.setHeader("Content-Type", "text/plain"); response.end(Buffer.concat(chunks));
    } else if (url.pathname === "/favicon.ico") { response.writeHead(204); response.end(); }
    else response.end("<title>empty owned fixture</title><main id=output>ready</main>");
  }));
  const attempts: BrowserRequest[] = [];
  const receipts = new Set<string>();
  return { origin, outside, attempts, receipts, targetHits, outsideHits: () => outsideHits,
    request: async (request, signal) => {
      attempts.push(request);
      const receiptId = `owned-browser-receipt-${randomUUID()}`;
      receipts.add(receiptId);
      if (new URL(request.url).origin !== origin) return { kind: "blocked", reason: "Outside the owned fixture origin", receiptId };
      // The browser has no listener/socket route. Only this host authority uses
      // real HTTP, with redirect:'manual' so each hop requires fresh admission.
      const result = await fetch(request.url, { method: request.method, headers: request.headers,
        body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
        redirect: "manual", signal });
      return { kind: "response", status: result.status,
        headers: [...result.headers.entries()].map(([name, value]) => ({ name, value })),
        body: new Uint8Array(await result.arrayBuffer()), receiptId };
    },
  };
}
async function browser(fixture: Fixture, options: Partial<BrowserSessionOptions> = {}): Promise<BrowserSession> {
  const session = await createBrowserSession({ workspace: directory(), request: fixture.request, ...options });
  sessions.push(session);
  return session;
}
// These are real Linux/bwrap/Chromium tests. No mock browser or reflected HTML
// is accepted as execution proof. Run this file on the approved Chromium VM;
// a strict seccomp/Chromium IPC incompatibility is an explicit test failure.
const nativeTest = process.platform === "linux" ? test : test.skip;

test("macOS cannot silently launch an unsandboxed local Chromium", async () => {
  if (process.platform !== "darwin") return;
  await expect(createBrowserSession({ workspace: directory(), request: async () => { throw new Error("Must not call"); } })).rejects.toThrow("admitted Linux worker backend");
});

nativeTest("owned vulnerable/fixed/negative HTML proves execution with a fresh unique window marker", async () => {
  const site = await fixture();
  const marker = `__owned_${randomUUID().replaceAll("-", "")}`;
  const token = randomUUID();
  const payload = `<script>window[${JSON.stringify(marker)}]=${JSON.stringify(token)};document.getElementById('output').textContent='executed-owned-script';</script>`;
  for (const path of ["vulnerable", "fixed", "negative"]) {
    const session = await browser(site);
    const navigation = await session.navigate(`${site.origin}/${path}?payload=${encodeURIComponent(payload)}`);
    const actual = await session.evaluate(`({marker:window[${JSON.stringify(marker)}] ?? null, text:document.getElementById('output').textContent})`);
    expect(navigation.evidenceEligible).toBe(true);
    expect(actual.evidenceEligible).toBe(true);
    expect(actual.traffic.every(item => item.delivered && !!item.receiptId && site.receipts.has(item.receiptId))).toBe(true);
    if (path === "vulnerable") {
      expect(actual.value).toEqual({ marker: token, text: "executed-owned-script" });
      expect(navigation.value.text).toContain("executed-owned-script");
    } else {
      expect(actual.value).toEqual({ marker: null, text: path === "fixed" ? payload : "No injected input was rendered" });
      if (path === "fixed") expect(navigation.value.dom).toContain("&lt;script&gt;");
    }
    await session.close();
  }
}, 180_000);

nativeTest("subresources and every redirect hop require host admission and real receipt links", async () => {
  const site = await fixture();
  const session = await browser(site);
  const proof = await session.navigate(`${site.origin}/scope`);
  expect(proof.evidenceEligible).toBe(false);
  expect(site.outsideHits()).toBe(0);
  expect(proof.traffic.some(item => item.url === `${site.origin}/redirect-out` && item.status === 302 && item.outcome === "fulfilled")).toBe(true);
  for (const destination of ["/pixel", "/redirect-destination"]) {
    const denied = proof.traffic.find(item => item.url === `${site.outside}${destination}`);
    expect(denied?.outcome).toBe("blocked");
    expect(denied?.status).toBeUndefined();
    expect(denied?.receiptId && site.receipts.has(denied.receiptId)).toBe(true);
  }
  // In-scope redirects are genuine delivered responses too, not merely a
  // resolved final URL obtained by the host fetch following redirects itself.
  const clean = await browser(site);
  const redirect = await clean.navigate(`${site.origin}/redirect-in`);
  expect(redirect.value.url).toBe(`${site.origin}/negative`);
  expect(redirect.traffic.some(item => item.status === 302 && item.url.endsWith("/redirect-in"))).toBe(true);
  expect(redirect.traffic.some(item => item.status === 200 && item.url.endsWith("/negative"))).toBe(true);
}, 90_000);

nativeTest("same-origin iframe JavaScript and requests stay behind the host gate", async () => {
  const site = await fixture();
  const session = await browser(site);
  await session.navigate(`${site.origin}/frame`);
  expect((await session.evaluate("window.frameExecuted")).value).toBe("child");
  expect(site.attempts.some(request => request.url.endsWith("/frame-child"))).toBe(true);
}, 60_000);

nativeTest("background transports and service workers are explicit unsupported evidence, never target responses", async () => {
  const site = await fixture();
  const session = await browser(site);
  const proof = await session.navigate(`${site.origin}/background`);
  expect(proof.unsupported.some(reason => reason.includes("WebSocket"))).toBe(true);
  expect(proof.unsupported.some(reason => reason.includes("ServiceWorker"))).toBe(true);
  expect(proof.unsupported.some(reason => reason.includes("Worker"))).toBe(true);
  expect(proof.evidenceEligible).toBe(false);
  expect(site.outsideHits()).toBe(0);
  expect(site.targetHits).not.toContain("/service-worker.js");
  expect(site.targetHits).not.toContain("/worker.js");
}, 60_000);

nativeTest("host receives bounded text POST bytes without browser-supplied credential headers", async () => {
  const site = await fixture();
  const session = await browser(site);
  await session.navigate(site.origin);
  const proof = await session.evaluate("fetch('/echo',{method:'POST',headers:{'Content-Type':'text/plain','Authorization':'browser-secret'},body:'owned-post-bytes'}).then(response=>response.text())");
  expect(proof.value).toBe("owned-post-bytes");
  const post = site.attempts.find(request => request.method === "POST");
  expect(post).toBeDefined();
  expect(Buffer.from(post!.body).toString()).toBe("owned-post-bytes");
  expect(post!.headers.authorization).toBeUndefined();
  expect(post!.headers.cookie).toBeUndefined();
}, 60_000);

nativeTest("DOM/evaluation bounds reject excess without returning unbounded page data", async () => {
  const site = await fixture();
  const session = await browser(site, { maxDomChars: 1024, maxEvaluationChars: 1024 });
  const proof = await session.navigate(`${site.origin}/large`);
  expect(proof.value.dom.length + proof.value.text.length).toBeLessThanOrEqual(1024);
  expect(proof.value.truncated).toBe(true);
  await expect(session.evaluate("'x'.repeat(4096)")).rejects.toThrow();
  expect((await session.evaluate("6 * 7")).value).toBe(42);
}, 60_000);

nativeTest("oversized real responses are blocked, not recast as target403 evidence", async () => {
  const site = await fixture();
  const session = await browser(site, { maxResponseBytes: 1024 });
  await expect(session.navigate(`${site.origin}/large`)).rejects.toThrow();
  // A denied document may terminate the renderer on its internal error page.
  // Receipts survive that fail-closed teardown without manufacturing HTTP 403.
  const proof = session.evidence();
  const denied = proof.traffic.find(item => item.url.endsWith("/large"));
  expect(denied?.outcome).toBe("blocked");
  expect(denied?.status).toBeUndefined();
  expect(proof.evidenceEligible).toBe(false);
}, 60_000);

nativeTest("fresh private profiles do not retain browser storage or history between sessions", async () => {
  const site = await fixture();
  const first = await browser(site);
  await first.navigate(site.origin);
  await first.evaluate("localStorage.setItem('owned-secret','private-first-session');true");
  await first.close();
  const second = await browser(site);
  await second.navigate(site.origin);
  expect((await second.evaluate("localStorage.getItem('owned-secret')")).value).toBeNull();
}, 90_000);

nativeTest("file/data navigation is rejected and page-initiated file transitions cannot return protected DOM", async () => {
  const site = await fixture();
  const protectedPath = join(directory(), "protected.txt");
  const secret = `private-browser-boundary-${randomUUID()}`;
  writeFileSync(protectedPath, secret);
  const session = await browser(site);
  await expect(session.navigate(`file://${protectedPath}`)).rejects.toThrow("HTTP(S)");
  await expect(session.navigate(`data:text/html,${secret}`)).rejects.toThrow("HTTP(S)");
  await session.navigate(site.origin);
  const proof = await session.evaluate(`fetch(${JSON.stringify(`file://${protectedPath}`)}).then(r=>r.text()).catch(()=> 'file-read-denied')`);
  expect(JSON.stringify(proof.value)).not.toContain(secret);
  expect(proof.value).toBe("file-read-denied");
}, 60_000);

nativeTest("cancellation aborts an outstanding host request and closes the browser tree", async () => {
  const site = await fixture();
  const entered = Promise.withResolvers<void>();
  const aborted = Promise.withResolvers<void>();
  const session = await browser(site, { request: async (request, signal) => {
    if (!request.url.endsWith("/slow")) return site.request(request, signal);
    entered.resolve();
    const wait = Promise.withResolvers<BrowserResponse>();
    const abort = () => { aborted.resolve(); wait.reject(new Error("owned host request cancelled")); };
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
    return wait.promise;
  } });
  const cancellation = new AbortController();
  const running = session.navigate(`${site.origin}/slow`, { signal: cancellation.signal });
  const observed = running.then(value => ({ value }), error => ({ error }));
  await entered.promise;
  cancellation.abort();
  expect("error" in await observed).toBe(true);
  await aborted.promise;
  await session.close();
  await expect(session.snapshot()).rejects.toThrow("cancelled");
}, 60_000);
