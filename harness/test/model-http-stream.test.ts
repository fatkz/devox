import { expect, test } from "bun:test";
import { createServer, type ServerResponse } from "node:http";
import { modelHttpStream } from "../src/model-http-stream";

async function listen(handler: (response: ServerResponse) => void) {
  const server = createServer((_request, response) => handler(response));
  const ready = Promise.withResolvers<void>();
  server.listen(0, "127.0.0.1", () => ready.resolve());
  await ready.promise;
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing owned fixture address");
  return { url: new URL(`http://127.0.0.1:${address.port}/responses`), close: () => { server.closeAllConnections(); server.close(); } };
}
const headers = new Headers({ "content-type": "application/json", authorization: "Bearer owned-test-secret" });
const body = Buffer.from('{"stream":true}');

test("Node bridge delivers headers and first chunk before completion without buffering", async () => {
  const first = Promise.withResolvers<void>(), release = Promise.withResolvers<void>();
  const fixture = await listen(response => {
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.write("first\n");
    first.resolve();
    void release.promise.then(() => response.end("second\n"));
  });
  try {
    const result = await modelHttpStream({ url: fixture.url, headers, body });
    await first.promise;
    const reader = result.body!.getReader();
    const chunk = await reader.read();
    expect(new TextDecoder().decode(chunk.value)).toBe("first\n");
    expect(chunk.done).toBe(false);
    release.resolve();
    let rest = "";
    for (;;) { const part = await reader.read(); if (part.done) break; rest += new TextDecoder().decode(part.value); }
    expect(rest).toBe("second\n");
  } finally { release.resolve(); fixture.close(); }
});

test("Node bridge performs one request and never follows redirects", async () => {
  let calls = 0;
  const fixture = await listen(response => { calls++; response.writeHead(307, { location: "/other" }); response.end("redirect"); });
  try {
    const result = await modelHttpStream({ url: fixture.url, headers, body });
    expect(result.status).toBe(307);
    expect(await result.text()).toBe("redirect");
    expect(calls).toBe(1);
  } finally { fixture.close(); }
});

test("Node bridge preserves native bearer/account/session headers and exact uncompressed bytes", async () => {
  const seen = Promise.withResolvers<{ headers: Record<string, string | string[] | undefined>; body: string }>();
  const server = createServer((request, response) => {
    let text = "";
    request.on("data", chunk => { text += chunk.toString(); });
    request.on("end", () => { seen.resolve({ headers: request.headers, body: text }); response.end("ok"); });
  });
  const ready = Promise.withResolvers<void>();
  server.listen(0, "127.0.0.1", () => ready.resolve()); await ready.promise;
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("No fixture port");
  try {
    const nativeHeaders = new Headers(headers);
    nativeHeaders.set("chatgpt-account-id", "owned-account"); nativeHeaders.set("session_id", "owned-session");
    const result = await modelHttpStream({ url: new URL(`http://127.0.0.1:${address.port}/responses`), headers: nativeHeaders, body });
    await result.text();
    expect(await seen.promise).toMatchObject({ body: body.toString(), headers: { authorization: "Bearer owned-test-secret", "chatgpt-account-id": "owned-account", session_id: "owned-session", "accept-encoding": "identity", "content-length": String(body.length) } });
  } finally { server.closeAllConnections(); server.close(); }
});

test("consumer cancellation destroys the owned physical socket", async () => {
  const closed = Promise.withResolvers<void>();
  const fixture = await listen(response => {
    response.writeHead(200, { "content-type": "text/event-stream" }); response.write("partial");
    response.on("close", () => closed.resolve());
  });
  const failures: string[] = [];
  try {
    const result = await modelHttpStream({ url: fixture.url, headers, body, onFailure: reason => failures.push(reason) });
    const reader = result.body!.getReader(); await reader.read(); await reader.cancel(); await closed.promise;
    expect(failures).toEqual(["cancelled"]);
  } finally { fixture.close(); }
});

test("byte ceilings and deadlines terminate a streaming socket", async () => {
  const fixture = await listen(response => { response.writeHead(200); response.write("too large"); });
  try {
    const failures: string[] = [];
    const result = await modelHttpStream({ url: fixture.url, headers, body, maxResponseBytes: 2, onFailure: reason => failures.push(reason) });
    await expect(result.text()).rejects.toThrow();
    expect(failures).toEqual(["response_too_large"]);
    const timed: string[] = [];
    const stalled = await modelHttpStream({ url: fixture.url, headers, body, timeoutMs: 30, onFailure: reason => timed.push(reason) });
    await expect(stalled.text()).rejects.toThrow();
    expect(timed).toEqual(["deadline_exceeded"]);
  } finally { fixture.close(); }
});

test("an already-aborted request cannot reach a physical socket", async () => {
  let calls = 0;
  const fixture = await listen(response => { calls++; response.end(); });
  try {
    await expect(modelHttpStream({ url: fixture.url, headers, body, signal: AbortSignal.abort() })).rejects.toThrow();
    expect(calls).toBe(0);
  } finally { fixture.close(); }
});
