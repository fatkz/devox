import { expect, test } from "bun:test";
import { workspaceArtifactPrefix } from "../src/workspace-scope";

test("lowest valid UUID generations produce canonical nonoverlapping worker artifact namespaces", () => {
  const generations = [
    "00000000000040008000000000000000",
    "00000000000040008000000000000001",
    "ffffffffffff4fff8fffffffffffffff",
    "ffffffffffff4fffbfffffffffffffff",
  ];
  const prefixes = generations.map(workspaceArtifactPrefix);
  for (const prefix of prefixes) {
    // The real worker and caller-scoped artifact router require at least 40 digits.
    expect(prefix).toMatch(/^[1-9][0-9]{39,}$/);
    const artifactId = `${prefix}17`;
    expect(BigInt(artifactId).toString()).toBe(artifactId);
  }
  for (let left = 0; left < prefixes.length; left++) {
    for (let right = left + 1; right < prefixes.length; right++) {
      expect(`${prefixes[left]}17`.startsWith(prefixes[right]!)).toBe(false);
      expect(`${prefixes[right]}17`.startsWith(prefixes[left]!)).toBe(false);
    }
  }
});

test("malformed generations cannot claim an artifact namespace", () => {
  for (const generation of ["", "0".repeat(31), "0".repeat(33), "G".repeat(32), "F".repeat(32)]) {
    expect(() => workspaceArtifactPrefix(generation)).toThrow();
  }
});
