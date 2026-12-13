import type { Receipt } from "./types";

const MARKER = "[redacted-session-secret]";
const WHOLE = JSON.stringify({ sessionResponseRedacted: true, reason: "bounded-secret-redaction" });
/** Known-secret masking; arbitrary hostile encodings are not a secrecy guarantee. */
export function redactKnownSecrets(text: string, input: string[]): string {
  const secrets = [...new Set(input.filter(Boolean))].sort((a, b) => b.length - a.length);
  if (!secrets.length) return text;
  if (Buffer.byteLength(text) > 2 * 1024 * 1024) return WHOLE;
  const replace = (value: string): string => {
    const parts: string[] = []; let cursor = 0, size = 0;
    while (cursor < value.length) {
      let at = -1, matched = "";
      for (const secret of secrets) { const index = value.indexOf(secret, cursor); if (index !== -1 && (at === -1 || index < at)) { at = index; matched = secret; } }
      if (at === -1) { parts.push(value.slice(cursor)); break; }
      const part = value.slice(cursor, at) + MARKER; parts.push(part); size += part.length;
      if (size > 2 * 1024 * 1024) return MARKER;
      cursor = at + matched.length;
    }
    return parts.join("");
  };
  let raw: unknown;
  try { raw = JSON.parse(text.replace(/^\uFEFF/, "")); }
  catch { return replace(text); }
  let changed = false, nodes = 0;
  const visit = (value: any, depth: number): any => {
    if (++nodes > 50000 || depth > 48) throw new Error("redaction bound");
    if (typeof value === "string") { const safe = replace(value); changed ||= safe !== value; return safe; }
    if (value === null || typeof value !== "object") {
      if (secrets.includes(String(value))) { changed = true; return MARKER; }
      return value;
    }
    if (Array.isArray(value)) return value.map(item => visit(item, depth + 1));
    return Object.fromEntries(Object.entries(value).map(([key, item]) => { const safe = replace(key); changed ||= safe !== key; return [safe, visit(item, depth + 1)]; }));
  };
  try {
    const safe = visit(raw, 0); if (!changed) return text;
    const encoded = JSON.stringify(safe); return Buffer.byteLength(encoded) > 2 * 1024 * 1024 ? WHOLE : encoded;
  } catch { return WHOLE; }
}

export function changedJsonPointers(original: string, changed: string): string[] {
  if (original === changed) return [];
  try {
    const left = JSON.parse(original.replace(/^\uFEFF/, "")), right = JSON.parse(changed.replace(/^\uFEFF/, ""));
    const paths = new Set<string>(); let nodes = 0;
    const visit = (a: any, b: any, path: string, depth: number): void => {
      if (++nodes > 50000 || depth > 48 || paths.size > 128) throw new Error("redaction diff bound");
      if (a === b) return;
      if (a === null || b === null || typeof a !== "object" || typeof b !== "object" || Array.isArray(a) !== Array.isArray(b)) { paths.add(path); return; }
      const keys = Object.keys(a).sort(), other = Object.keys(b).sort();
      if (JSON.stringify(keys) !== JSON.stringify(other)) { paths.add(path); return; }
      for (const key of keys) visit(a[key], b[key], `${path}/${key.replaceAll("~", "~0").replaceAll("/", "~1")}`, depth + 1);
    };
    visit(left, right, "", 0); return [...paths];
  } catch { return [""]; }
}
export function redactedPointer(receipt: Receipt, path: string): boolean {
  return (receipt.redaction?.paths ?? []).some(redacted => redacted === "" || path === redacted || path.startsWith(redacted + "/") || redacted.startsWith(path + "/"));
}
