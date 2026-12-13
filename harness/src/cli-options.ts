export function options(
  args: string[],
  allowed: readonly string[],
): Record<string, string> {
  const result: Record<string, string> = {};
  for (let index = 0; index < args.length; index += 2) {
    const name = args[index];
    const value = args[index + 1];
    if (
      !allowed.includes(name) ||
      !value ||
      value.startsWith("--") ||
      Object.hasOwn(result, name)
    ) {
      throw new Error(`Unknown, duplicate or missing option: ${name}`);
    }
    result[name] = value;
  }
  return result;
}

export function required(
  opts: Record<string, string>,
  key: string,
): string {
  if (!opts[key]) throw new Error(`Required option: ${key}`);
  return opts[key];
}
