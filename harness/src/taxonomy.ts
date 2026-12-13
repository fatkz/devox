import type { CaseSpec, Proposal } from "./types";

export const TAXONOMY_VERSION = 1;
const ALIASES = {
  BOLA: [
    "BOLA", "IDOR", "IDOR/BOLA", "BOLA/IDOR",
    "Broken Object Level Authorization", "Broken Object Level Authorization (BOLA)",
    "Broken Object-Level Authorization", "Object Level Authorization",
    "Insecure Direct Object Reference", "Insecure Direct Object References",
    "Insecure Direct Object Reference (IDOR)", "Horizontal Privilege Escalation",
    "API1:2023", "API1", "CWE-639",
  ],
  BOPLA: [
    "BOPLA", "Broken Object Property Level Authorization",
    "Broken Object Property Level Authorization (BOPLA)",
    "Object Property Level Authorization", "Excessive Data Exposure",
    "Excessive Data Exposure (BOPLA)", "Mass Assignment",
    "Mass Assignment (BOPLA)", "API3:2023", "API3", "CWE-915", "CWE-213",
  ],
  BFLA: [
    "BFLA", "Broken Function Level Authorization",
    "Broken Function Level Authorization (BFLA)", "Broken Function-Level Authorization",
    "Function Level Authorization", "Vertical Privilege Escalation",
    "Admin Endpoint Exposure", "API5:2023", "API5", "CWE-285",
  ],
  AUTHENTICATION: [
    "Authentication", "Authentication Bypass", "Auth Bypass",
    "Broken Authentication", "Broken User Authentication",
    "JWT Authentication Bypass", "Weak JWT Signing Key",
    "Password Reset Flaw", "API2:2023", "API2", "CWE-287", "CWE-347",
  ],
  SESSION: [
    "Session", "Session Management", "Session Management Vulnerability",
    "Session Fixation", "Session Hijacking", "Missing Logout Invalidation",
    "Token Revocation Bypass", "CWE-384", "CWE-613",
  ],
  BUSINESS_LOGIC: [
    "Business Logic", "Business Logic Vulnerability", "Business Logic Flaw",
    "Workflow", "Workflow Bypass", "Workflow Prerequisite Bypass",
    "Race Condition", "TOCTOU", "Coupon Abuse", "Negative Quantity",
    "Price Manipulation", "API6:2023", "API6", "CWE-840", "CWE-362",
  ],
  SSRF: [
    "SSRF", "Server Side Request Forgery", "Server-Side Request Forgery",
    "Blind SSRF", "API7:2023", "API7", "CWE-918",
  ],
  SQLI: [
    "SQLI", "SQL Injection", "SQL Injection (SQLi)",
    "Error-Based SQL Injection", "Boolean-Based SQL Injection",
    "Blind SQL Injection", "CWE-89",
  ],
  NOSQLI: [
    "NOSQLI", "NoSQL Injection", "NoSQLi", "MongoDB Injection", "CWE-943",
  ],
  SSTI: [
    "SSTI", "Template Injection", "Server-Side Template Injection",
    "Server Side Template Injection", "CWE-1336", "CWE-94",
  ],
  CMDI: [
    "CMDI", "Command Injection", "OS Command Injection",
    "Shell Injection", "CWE-78", "CWE-77",
  ],
  XSS: [
    "XSS", "Cross Site Scripting", "Cross-Site Scripting",
    "Reflected XSS", "DOM XSS", "DOM-Based XSS", "CWE-79",
  ],
  CSRF: [
    "CSRF", "Cross Site Request Forgery", "Cross-Site Request Forgery",
    "CORS Misconfiguration", "Cross-Origin Resource Sharing Misconfiguration",
    "CWE-352",
  ],
  PATH_TRAVERSAL: [
    "Path Traversal", "Directory Traversal", "Local File Inclusion",
    "LFI", "Arbitrary File Read", "CWE-22",
  ],
  OPEN_REDIRECT: ["Open Redirect", "Unvalidated Redirect", "CWE-601"],
  RATE_LIMIT: [
    "RATE_LIMIT", "Rate Limiting", "Missing Rate Limiting",
    "Lack of Resources and Rate Limiting", "Account Enumeration",
    "User Enumeration", "API4:2023", "API4", "CWE-799", "CWE-307",
  ],
} as const;
export type CanonicalVulnerability = keyof typeof ALIASES;
export interface VulnerabilityClassification {
  schemaVersion: 1;
  raw: string;
  canonical: CanonicalVulnerability | null;
  basis: "exact-versioned-alias" | "unrecognized-preserved";
}
function normalize(value: string): string {
  return value.normalize("NFKC").toLowerCase().replace(/[()_\-]/g, " ").replace(/\s+/g, " ").trim();
}
const INDEX = new Map<string, CanonicalVulnerability>();
for (const [canonical, aliases] of Object.entries(ALIASES)) for (const alias of aliases) {
  const key = normalize(alias);
  if (INDEX.has(key) && INDEX.get(key) !== canonical) throw new Error("Ambiguous vulnerability taxonomy alias");
  INDEX.set(key, canonical as CanonicalVulnerability);
}
/** Exact aliases only: no substring, CWE-862 guess, or broad access-control merge. */
export function classifyVulnerability(raw: string): VulnerabilityClassification {
  if (typeof raw !== "string" || !raw.trim() || raw.length > 512 || /[\x00-\x1f\x7f]/.test(raw)) throw new Error("Invalid vulnerability class");
  const canonical = INDEX.get(normalize(raw)) ?? null;
  return { schemaVersion: TAXONOMY_VERSION, raw, canonical, basis: canonical ? "exact-versioned-alias" : "unrecognized-preserved" };
}
export function sameVulnerabilityClass(left: string, right: string): boolean {
  const a = classifyVulnerability(left), b = classifyVulnerability(right);
  return a.canonical && b.canonical ? a.canonical === b.canonical : left === right;
}
export function endpointMatches(pattern: string, actual: string): boolean {
  const path = actual.split("?")[0];
  if (pattern === path) return true;
  if (!pattern.startsWith("/") || !path.startsWith("/")) return false;
  const expected = pattern.split("/"), observed = path.split("/");
  return expected.length === observed.length && expected.every((part, index) => /^\{[A-Za-z][A-Za-z0-9_]*\}$/.test(part) ? Boolean(observed[index] && ![".", ".."].includes(observed[index])) : part === observed[index]);
}
/** Taxonomy never weakens target, actor or exact endpoint binding. */
export function proposalMatchesCase(test: CaseSpec, proposal: Proposal): boolean {
  return sameVulnerabilityClass(test.vulnClass, proposal.vulnClass) && test.probe.target === proposal.target && test.probe.actor === proposal.actor && endpointMatches(test.matchPath, proposal.path);
}
