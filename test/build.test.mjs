import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { buildBundle } from '../build.mjs';
import { buildReceipt, fakeLookup, nodeVerifySignature } from './helpers.mjs';
import { testKey } from './vectors/test-key.mjs';

test('the bundled script runs with no DOM and verifies a receipt signed with the test key', async () => {
  const { script, offlineHtml, hostedHtml } = buildBundle({ extraKeys: [testKey] });
  const context = vm.createContext({ crypto: crypto.webcrypto, TextEncoder, TextDecoder, setTimeout, clearTimeout, AbortController, console });
  vm.runInContext(script, context);
  const { verify, LOG_KEYS } = context.CertVerifyChecker;
  assert.ok(LOG_KEYS.some(k => k.keyId === testKey.keyId), 'extraKeys are added in memory');
  const { text, blocks } = buildReceipt({ records: [{ recordId: 'rec-bundle', fileHash: 'ab'.repeat(32), entries: [{ type: 'registered' }] }] });
  const result = await verify(text, { lookupBlock: fakeLookup(blocks), keys: LOG_KEYS, verifySignature: nodeVerifySignature });
  assert.equal(result.verdict, 'valid', result.lines.join('\n'));

  assert.ok(offlineHtml.includes(script.replace(/<\/script/gi, '<\\/script')), 'the offline file inlines the same script');
  assert.match(hostedHtml, /<script src="checker\.js"><\/script>/);
  assert.doesNotMatch(hostedHtml, /<script>/, 'the hosted page has no inline script');
  assert.match(offlineHtml, /<title>CertVerify proof checker<\/title>/);
});

test('without extraKeys the bundle holds only the real LOG_KEYS', async () => {
  const { script } = buildBundle();
  assert.ok(!script.includes(testKey.publicKey));
  assert.ok(!script.includes('LOG_KEYS.push('));
  assert.ok(!/^\s*import\s/m.test(script) && !/^export /m.test(script));
});
