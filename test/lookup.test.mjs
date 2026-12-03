import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fetchReceiptForPdf } from '../src/lookup.js';
import { bytesToHex } from '../src/sha256.js';
import { nodeSha256 } from './helpers.mjs';

const API = 'https://api.northwind.example';
const PREFIX = `${API}/api/log/receipt?hash=`;
const bytesOf = (text) => new Uint8Array(Buffer.from(text, 'latin1'));
const hashOf = (bytes) => bytesToHex(nodeSha256(bytes));
const json = (status, body) => ({ status, text: async () => JSON.stringify(body) });
const NOT_REGISTERED = json(404, { error: 'not_registered' });

/**
 * A fake fetch that records the URLs it is asked for and answers from a table keyed by hash;
 * unknown hashes answer not_registered. An answer may be a function (to throw).
 */
function fakeFetch(table = {}) {
  const urls = [];
  const fetchFn = async (url) => {
    urls.push(url);
    const hash = url.slice(url.indexOf('?hash=') + 6);
    const answer = table[hash];
    if (typeof answer === 'function') return answer();
    return answer || NOT_REGISTERED;
  };
  return { urls, fetchFn };
}

const lookup = (bytes, fetchFn, apiBase = API) => fetchReceiptForPdf(bytes, { sha256: nodeSha256, apiBase, fetchFn });

test('1. a registered whole file is found with one request', async () => {
  const bytes = bytesOf('%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
  const body = JSON.stringify({ format: 'certverify-proof/1', code: 'CERT-AB12CD' });
  const { urls, fetchFn } = fakeFetch({ [hashOf(bytes)]: { status: 200, text: async () => body } });
  const result = await lookup(bytes, fetchFn);
  assert.equal(urls[0], `${PREFIX}${hashOf(bytes)}`);
  assert.deepEqual(result, { kind: 'found', text: body, hash: hashOf(bytes) });
  assert.equal(urls.length, 1);
});

test('2. a signed copy finds the registered original, longest prefix first', async () => {
  const original = '%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n';
  const text = `${original}2 0 obj\n<< /Sig 1 >>\nendobj\n%%EOF\n`;
  const bytes = bytesOf(text);
  const withLf = bytesOf(original);
  const withoutFinalLf = bytesOf(text.slice(0, -1));
  const { urls, fetchFn } = fakeFetch({ [hashOf(withLf)]: json(200, { code: 'CERT-AB12CD' }) });
  const result = await lookup(bytes, fetchFn);
  assert.equal(result.kind, 'found');
  assert.equal(result.hash, hashOf(withLf));
  assert.deepEqual(urls, [
    `${PREFIX}${hashOf(bytes)}`,
    `${PREFIX}${hashOf(withoutFinalLf)}`,
    `${PREFIX}${hashOf(withLf)}`,
  ]);
});

test('3. not_in_log_yet returns the code and stops', async () => {
  const bytes = bytesOf('%PDF-1.4\n%%EOF\nmore\n%%EOF\n');
  const { urls, fetchFn } = fakeFetch({ [hashOf(bytes)]: json(404, { error: 'not_in_log_yet', code: 'CERT-AB12CD' }) });
  assert.deepEqual(await lookup(bytes, fetchFn), { kind: 'not_in_log_yet', code: 'CERT-AB12CD' });
  assert.equal(urls.length, 1);

  // Without a string code the code is null.
  const other = fakeFetch({ [hashOf(bytes)]: json(404, { error: 'not_in_log_yet' }) });
  assert.deepEqual(await lookup(bytes, other.fetchFn), { kind: 'not_in_log_yet', code: null });
});

test('4. when no candidate is registered, every distinct candidate is asked once, at most 11', async () => {
  // Two markers: the whole file, then (longest first) the file without its final \n, the first
  // prefix with its \n and without it.
  const small = bytesOf('%PDF-1.4\n%%EOF\nmore\n%%EOF\n');
  const a = fakeFetch();
  assert.deepEqual(await lookup(small, a.fetchFn), { kind: 'not_registered' });
  assert.equal(a.urls.length, 4);
  assert.equal(new Set(a.urls).size, 4);

  // Ten markers, the last at the very end: 19 prefixes, of which only the 10 longest are asked.
  let text = '%PDF-1.4\n';
  for (let i = 1; i <= 10; i++) text += `${i} 0 obj\n<<>>\nendobj\n%%EOF\n`;
  const bytes = bytesOf(text);
  const b = fakeFetch();
  assert.deepEqual(await lookup(bytes, b.fetchFn), { kind: 'not_registered' });
  assert.equal(b.urls.length, 11);
  assert.equal(new Set(b.urls).size, 11);
  assert.equal(b.urls[0], `${PREFIX}${hashOf(bytes)}`);
  assert.equal(b.urls[1], `${PREFIX}${hashOf(bytes.subarray(0, bytes.length - 1))}`);
});

test('5. a failed request makes the result unreachable, with the first reason', async () => {
  const bytes = bytesOf('%PDF-1.4\n%%EOF\nmore');
  const thrown = fakeFetch({ [hashOf(bytes)]: () => { throw new TypeError('Failed to fetch'); } });
  assert.deepEqual(await lookup(bytes, thrown.fetchFn), { kind: 'unreachable', reason: 'network error' });
  assert.ok(thrown.urls.length >= 2, 'the next candidate is still asked');

  const failed = fakeFetch({ [hashOf(bytes)]: json(500, { error: 'server_error' }) });
  assert.deepEqual(await lookup(bytes, failed.fetchFn), { kind: 'unreachable', reason: 'HTTP 500' });
  assert.ok(failed.urls.length >= 2);
});

test('6. with apiBase "" the URLs are on the same site', async () => {
  const bytes = bytesOf('%PDF-1.4\n%%EOF\n');
  const { urls, fetchFn } = fakeFetch();
  await lookup(bytes, fetchFn, '');
  assert.ok(urls.length >= 1);
  for (const url of urls) assert.ok(url.startsWith('/api/log/receipt?hash='), url);
});

test('7. the most recent registered revision wins', async () => {
  const first = '%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n';
  const second = `${first}2 0 obj\n<< /Sig 1 >>\nendobj\n%%EOF\n`;
  const text = `${second}3 0 obj\n<< /Sig 2 >>\nendobj\n%%EOF\n`;
  const { fetchFn } = fakeFetch({
    [hashOf(bytesOf(first))]: json(200, { code: 'CERT-AB12CD' }),
    [hashOf(bytesOf(second))]: json(200, { code: 'CERT-CD34EF' }),
  });
  const result = await lookup(bytesOf(text), fetchFn);
  assert.equal(result.kind, 'found');
  assert.equal(JSON.parse(result.text).code, 'CERT-CD34EF');
});
