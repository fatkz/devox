import { expect, test } from 'bun:test';
import { join } from 'node:path';
import { ROOT } from '../src/paths';

for (const scenario of ['baseline', 'rag', 'skill-rag', 'cancel-resume']) {
  test(`native conversational ${scenario} uses owned HTTP, actual SDK tools and one portable usage authority`, async () => {
    const child = Bun.spawn([process.execPath, '--no-env-file', '--no-install', '--config=/dev/null',
      join(ROOT, 'harness/test/helpers/conversational-native-fixture.ts'), scenario],
      { cwd: ROOT, stdin: 'ignore', stdout: 'pipe', stderr: 'pipe', env: { PATH: '/usr/local/bin:/usr/bin:/bin', LANG: 'C' } });
    const timeout = setTimeout(() => child.kill('SIGKILL'), 30000);
    try {
      const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
      if (code !== 0) throw new Error(`Owned native research fixture failed (${scenario}): ${stderr.slice(-6000)}`);
      const line = stdout.split('\n').find(value => value.startsWith('OWNED_NATIVE_RESEARCH_RESULT '));
      if (!line) throw new Error('Owned native fixture did not return its execution result');
      const result: unknown = JSON.parse(line.slice('OWNED_NATIVE_RESEARCH_RESULT '.length));
      expect(result).toMatchObject({ scenario, realProviderInference: false, independentConfirmedFindings: 1,
        portableAuthorityExportVerified: true, runLocalModelRows: 0, systemGateS: false });
    } finally {
      clearTimeout(timeout);
      if (child.exitCode === null) child.kill('SIGKILL');
      await child.exited;
    }
  }, 35000);
}

for (const [scenario, outcome] of [
  ['compare', 'completed'],
  ['compare-cancel', 'cancelled'],
  ['compare-decline', 'declined'],
  ['compare-selection', 'selection-rejected'],
] as const) {
  test(`native coordinator ${scenario} preserves approval, isolation and provenance`, async () => {
    const child = Bun.spawn([process.execPath, '--no-env-file', '--no-install', '--config=/dev/null',
      join(ROOT, 'harness/test/helpers/conversational-native-fixture.ts'), scenario],
      { cwd: ROOT, stdin: 'ignore', stdout: 'pipe', stderr: 'pipe',
        env: { PATH: '/usr/local/bin:/usr/bin:/bin', LANG: 'C' } });
    const timer = setTimeout(() => child.kill('SIGKILL'), 90000);
    try {
      const [stdout, stderr, code] = await Promise.all([
        new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited,
      ]);
      if (code !== 0) throw new Error(`Owned native comparison failed (${scenario}): ${stderr.slice(-6000)}`);
      const line = stdout.split('\n').find(value => value.startsWith('OWNED_NATIVE_COMPARISON_RESULT '));
      if (!line) throw new Error('Owned native comparison did not return its result');
      const result = JSON.parse(line.slice('OWNED_NATIVE_COMPARISON_RESULT '.length));
      expect(result).toMatchObject({ scenario, outcome, realProviderInference: false, systemGateS: false });
      if (scenario === 'compare' || scenario === 'compare-cancel') {
        expect(result.executionSource).toBe('injected-host-test-driver');
      }
    } finally {
      clearTimeout(timer);
      if (child.exitCode === null) child.kill('SIGKILL');
      await child.exited;
    }
  }, 95000);
}
