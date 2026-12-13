import { randomBytes } from "node:crypto";
import type { BrowserSnapshot } from "./browser-session";
import type { BrowserArm, BrowserCaseSpec, BrowserChallenge, BrowserControl } from "./browser-research-types";
import type { RequestSpec } from "./types";

export interface BrowserArmSpec {
  arm: BrowserArm;
  index: number;
  name: string;
  request: RequestSpec;
  expectStatus: number[];
}
export function browserArms(test: BrowserCaseSpec): BrowserArmSpec[] {
  const controls = (arm: BrowserArm, values: BrowserControl[]): BrowserArmSpec[] => values.map((value, index) => ({ arm, index, name: value.name, request: value.request, expectStatus: value.expectStatus }));
  return [
    ...controls("positive", test.browser.positive),
    { arm: "probe", index: 0, name: "independent-probe", request: test.probe, expectStatus: test.browser.probeStatus },
    ...controls("fixed", test.browser.fixed),
    ...controls("negative", test.browser.negative),
  ];
}
export function newBrowserChallenge(): BrowserChallenge {
  return { slot: `harness_exec_${randomBytes(16).toString("hex")}`, nonce: randomBytes(16).toString("hex") };
}
export function browserChallengePayload(challenge: BrowserChallenge): string {
  if (!/^harness_exec_[a-f0-9]{32}$/.test(challenge.slot) || !/^[a-f0-9]{32}$/.test(challenge.nonce)) throw new Error("Invalid private browser challenge");
  // Reflection contains script source, not the resulting output element. The
  // worker omits script nodes and escapes text in its isolated DOM serializer.
  return `<script>(()=>{const n=document.createElement("output");n.id="${challenge.slot}";n.textContent="${challenge.nonce}";document.documentElement.appendChild(n)})()</script>`;
}
export function materializeBrowserRequest(request: RequestSpec, origin: string, parameter: string, challenge: BrowserChallenge): RequestSpec {
  const url = new URL(request.path, origin);
  url.searchParams.set(parameter, browserChallengePayload(challenge));
  return { ...request, method: "GET", path: url.pathname + url.search };
}
export function browserExecutionObserved(snapshot: BrowserSnapshot | null, challenge: BrowserChallenge): boolean | null {
  browserChallengePayload(challenge);
  if (!snapshot || snapshot.truncated) return null;
  return snapshot.dom.includes(`<output id="${challenge.slot}">${challenge.nonce}</output>`);
}
