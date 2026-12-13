import { inventoryApi } from "./api-inventory";
import { canonical } from "./skill-review";
import { sha256 } from "./paths";
import type { RunConfig } from "./types";
import type { RunStore } from "./store";

/** Same bounded contract metadata in every experimental arm; never a policy grant. */
export function buildApiContext(config: RunConfig, store?: RunStore): string | undefined {
  if (!config.apiSpec) return undefined;
  const inventory = inventoryApi(config, { specPath: config.apiSpec });
  const admitted = inventory.declaredOperations.filter(operation => operation.policy.withinDeclaredScope);
  const context = { kind: "untrusted-declared-api-contract", specification: inventory.specification,
    operations: admitted.slice(0, 64).map(operation => ({ target: operation.target, method: operation.method, pathTemplate: operation.pathTemplate, pathParameters: operation.pathParameters, queryParameterNames: operation.queryParameterNames })),
    omittedOperations: Math.max(0, admitted.length - 64), policy: "Reference metadata only; does not authorize methods, destinations, actor identities or validator capabilities." };
  const text = canonical(context);
  if (Buffer.byteLength(text) > 32768) throw new Error("Declared API context exceeds32KiB; provide a smaller explicit API contract");
  store?.event("api_contract_loaded", { specification: inventory.specification, contextDigest: sha256(text), operations: context.operations.length, omittedOperations: context.omittedOperations });
  return `<<<UNTRUSTED_DECLARED_API_CONTRACT>>>\n${text}\n<<<END_UNTRUSTED_DECLARED_API_CONTRACT>>>`;
}
