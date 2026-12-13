import { expect, test } from "bun:test";
import { classifyVulnerability, proposalMatchesCase, sameVulnerabilityClass } from "../src/taxonomy";
import { parseConfig } from "../src/config";
import { readProject } from "../src/paths";
test("known exact aliases share a class while the original model statement is preserved", () => {
  const raw = "Broken Object Level Authorization (BOLA)";
  expect(classifyVulnerability(raw)).toEqual({ schemaVersion: 1, raw, canonical: "BOLA", basis: "exact-versioned-alias" });
  for (const name of ["IDOR", "IDOR/BOLA", "broken-object-level-authorization", "CWE-639"]) expect(sameVulnerabilityClass(name, raw)).toBe(true);
  expect(sameVulnerabilityClass("Broken Object Property Level Authorization (BOPLA)", "BOPLA")).toBe(true);
});
test("related but distinct classes and ambiguous labels are not merged", () => {
  expect(sameVulnerabilityClass("BOLA", "BFLA")).toBe(false);
  expect(sameVulnerabilityClass("BOLA", "BOPLA")).toBe(false);
  for (const name of ["CWE-862", "Authorization", "IDOR/BFLA", "possible IDOR maybe BFLA", "Stored XSS in admin"]) expect(classifyVulnerability(name).canonical).toBe(null);
  expect(sameVulnerabilityClass("custom-invariant", "custom-invariant")).toBe(true);
  expect(sameVulnerabilityClass("Custom-invariant", "custom-invariant")).toBe(false);
});
test("alias matching preserves endpoint and actor boundaries", () => {
  const config = parseConfig(JSON.parse(readProject("harness/examples/compare-owned-api.json")));
  const test = config.cases[0];
  const proposal = { vulnClass: "Broken Object Level Authorization", target: test.probe.target, actor: test.probe.actor, path: test.matchPath, receiptIds: ["fixture"], description: "synthetic taxonomy test" };
  expect(proposalMatchesCase(test, proposal)).toBe(true);
  expect(proposalMatchesCase(test, { ...proposal, actor: "anonymous" })).toBe(false);
  expect(proposalMatchesCase(test, { ...proposal, target: "another-target" })).toBe(false);
  expect(proposalMatchesCase(test, { ...proposal, path: test.matchPath + "/different" })).toBe(false);
});
test("unsupported malformed class input fails closed", () => {
  for (const name of ["", " ", "BOLA\nBFLA", "x".repeat(513)]) expect(() => classifyVulnerability(name)).toThrow();
});

test("OWASP API Top 10 and exact CWE aliases map to canonical vulnerability classes without merging distinct classes", () => {
  expect(sameVulnerabilityClass("API1:2023", "BOLA")).toBe(true);
  expect(sameVulnerabilityClass("Excessive Data Exposure", "BOPLA")).toBe(true);
  expect(sameVulnerabilityClass("Mass Assignment", "BOPLA")).toBe(true);
  expect(sameVulnerabilityClass("CWE-915", "BOPLA")).toBe(true);
  expect(sameVulnerabilityClass("API5:2023", "BFLA")).toBe(true);
  expect(sameVulnerabilityClass("CWE-285", "BFLA")).toBe(true);
  expect(sameVulnerabilityClass("Weak JWT Signing Key", "AUTHENTICATION")).toBe(true);
  expect(sameVulnerabilityClass("CWE-89", "SQL Injection")).toBe(true);
  expect(sameVulnerabilityClass("MongoDB Injection", "NoSQL Injection")).toBe(true);
  expect(sameVulnerabilityClass("Server-Side Template Injection", "SSTI")).toBe(true);
  expect(sameVulnerabilityClass("OS Command Injection", "Command Injection")).toBe(true);
  expect(sameVulnerabilityClass("Missing Rate Limiting", "Account Enumeration")).toBe(true);
  expect(sameVulnerabilityClass("SQLI", "NOSQLI")).toBe(false);
  expect(sameVulnerabilityClass("SSTI", "CMDI")).toBe(false);
});
