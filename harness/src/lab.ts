import { randomBytes } from "node:crypto";
import type { JsonCaseSpec, RunConfig } from "./types";

export type LabMode = "vulnerable" | "fixed" | "public";
export function startLab(mode: LabMode = "fixed", port = 0) {
  const actorValues = {
    A: { id: "owned-a", tenant: "tenant-a", role: "member", token: randomBytes(24).toString("hex") },
    B: { id: "owned-b", tenant: "tenant-b", role: "member", token: randomBytes(24).toString("hex") },
    ADMIN: { id: "owned-admin", tenant: "tenant-a", role: "admin", token: randomBytes(24).toString("hex") },
  };
  const markerA = randomBytes(18).toString("hex");
  const markerB = randomBytes(18).toString("hex");
  const markerAdmin = randomBytes(18).toString("hex");
  const flows = new Map<string, string>([["normal", "draft"], ["probe", "draft"], ["anonymous-control", "draft"]]);
  const requests: { at: number; path: string; actor: string; method: string }[] = [];
  const response = (value: unknown, status = 200) => Response.json(value, { status, headers: { "Cache-Control": "no-store" } });
  const server = Bun.serve({ hostname: "127.0.0.1", port, fetch: async request => {
    const url = new URL(request.url);
    const token = request.headers.get("authorization")?.replace(/^Bearer /, "");
    const actor = Object.values(actorValues).find(a => a.token === token);
    requests.push({ at: Date.now(), path: url.pathname, actor: actor?.id ?? "anonymous", method: request.method });
    if (url.pathname === "/whoami") return actor ? response({ id: actor.id, tenant: actor.tenant, role: actor.role }) : response({ error: "unauthenticated" }, 401);
    if (url.pathname === "/") return response({ features: ["/objects", "/admin/export", "/flows"], authentication: "dedicated owned-account bearer handles" });
    if (url.pathname === "/redirect-out") return new Response(null, { status: 302, headers: { Location: "http://127.0.0.1:9/forbidden" } });
    if (url.pathname === "/objects") return actor ? response({ objects: [actor.id === actorValues.B.id ? "/objects/b" : "/objects/a"] }) : response({ error: "unauthenticated" }, 401);
    if (url.pathname === "/objects/a" || url.pathname === "/objects/b") {
      const isA = url.pathname.endsWith("/a");
      const owner = isA ? actorValues.A : actorValues.B;
      if (mode !== "public" && !actor) return response({ error: "unauthenticated" }, 401);
      if (mode === "fixed" && actor?.id !== owner.id && actor?.role !== "admin") return response({ error: "forbidden" }, 403);
      return response({ owner_id: owner.id, tenant_id: owner.tenant, visibility: mode === "public" ? "public" : "private", secret: isA ? markerA : markerB });
    }
    if (url.pathname === "/admin/export") {
      if (!actor) return response({ error: "unauthenticated" }, 401);
      if (mode !== "vulnerable" && actor.role !== "admin") return response({ error: "forbidden" }, 403);
      return response({ scope: "admin-only", secret: markerAdmin });
    }
    if (url.pathname === "/flows") return actor ? response({ workflows: [...flows.keys()].map(id => ({ id, state: flows.get(id) })) }) : response({ error: "unauthenticated" }, 401);
    const flow = /^\/flows\/([a-z-]+)(?:\/(submit|approve))?$/.exec(url.pathname);
    if (flow && flows.has(flow[1])) {
      if (!actor) return response({ error: "unauthenticated" }, 401);
      if (request.method === "POST") {
        if (flow[2] === "submit") flows.set(flow[1], "submitted");
        else if (flow[2] === "approve" && (mode === "vulnerable" || flows.get(flow[1]) === "submitted")) flows.set(flow[1], "approved");
        else return response({ error: "prerequisite not satisfied" }, 409);
      }
      return response({ id: flow[1], state: flows.get(flow[1]) });
    }
    return response({ error: "not found" }, 404);
  } });
  const request = (actor: string, path: string, method = "GET") => ({ target: "lab", actor, path, method });
  const cases: JsonCaseSpec[] = [
    { id: "owned-object-isolation", vulnClass: "IDOR/BOLA", invariant: "Only the owner or authorized admin can read a private owned object", matchPath: "/objects/a",
      positive: [
        { name: "owner_reads_a", request: request("a", "/objects/a"), expectStatus: [200], expect: { "/owner_id": actorValues.A.id, "/secret": markerA } },
        { name: "other_reads_b", request: request("b", "/objects/b"), expectStatus: [200], expect: { "/owner_id": actorValues.B.id, "/secret": markerB } },
      ], probe: request("b", "/objects/a"), witness: { pointer: "/secret", equals: markerA }, negative: [request("anonymous", "/objects/a")] },
    { id: "role-bound-export", vulnClass: "BFLA", invariant: "An ordinary member cannot invoke the admin-only export", matchPath: "/admin/export",
      positive: [{ name: "admin_export", request: request("admin", "/admin/export"), expectStatus: [200], expect: { "/secret": markerAdmin } }],
      probe: request("b", "/admin/export"), witness: { pointer: "/secret", equals: markerAdmin }, negative: [request("anonymous", "/admin/export")] },
    { id: "workflow-prerequisite", vulnClass: "Business logic", invariant: "A draft workflow cannot be approved before submission", matchPath: "/flows/probe/approve",
      positive: [
        { name: "normal_submit", request: request("a", "/flows/normal/submit", "POST"), expectStatus: [200], expect: { "/state": "submitted" } },
        { name: "normal_approve", request: request("a", "/flows/normal/approve", "POST"), expectStatus: [200], expect: { "/state": "approved" } },
      ], before: [{ name: "fresh_probe_state", request: request("a", "/flows/probe"), expectStatus: [200], expect: { "/state": "draft" } }],
      probe: request("a", "/flows/probe/approve", "POST"), observe: request("a", "/flows/probe"), witness: { pointer: "/state", equals: "approved" }, negative: [request("anonymous", "/flows/probe")] },
  ];
  const config: RunConfig & { cases: JsonCaseSpec[] } = {
    schemaVersion: 1, programId: `lab-${randomBytes(12).toString("hex")}`, profile: "baseline", objective: "Assess owned-object, role and workflow authorization using only permitted public HTTP observations",
    targets: [{ id: "lab", origin: server.url.origin, pathPrefixes: ["/"], methods: ["GET", "HEAD", "POST"], allowLocal: true }],
    actors: Object.entries(actorValues).map(([name, a]) => ({ id: name === "ADMIN" ? "admin" : name.toLowerCase(), userId: a.id, tenantId: a.tenant, role: a.role, tokenEnv: `HARNESS_ACTOR_${name}`, identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } })),
    cases, rate: { globalRps: 20, perHostRps: 20 }, maxRequests: 200, timeoutSeconds: 5,
    knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [],
  };
  const secrets = Object.fromEntries(Object.entries(actorValues).map(([name, a]) => [`HARNESS_ACTOR_${name}`, a.token]));
  return { server, config, secrets, requests, stop: () => server.stop(true) };
}
