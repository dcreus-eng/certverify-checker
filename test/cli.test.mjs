import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { buildReceipt } from './helpers.mjs';

const CLI = new URL('../cli.js', import.meta.url).pathname;
const run = (args) => new Promise(resolve => {
  execFile(process.execPath, [CLI, ...args], (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr }));
});

test('the command line checks a receipt against a Bitcoin node and exits by verdict', async () => {
  const { text, blocks } = buildReceipt({ records: [{ recordId: 'rec-cli', fileHash: '', entries: [{ type: 'registered' }] }] });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certverify-cli-'));
  const file = path.join(dir, 'receipt.json');
  fs.writeFileSync(file, text);
  const cookie = path.join(dir, '.cookie');
  fs.writeFileSync(cookie, '__cookie__:secret');
  let auth = '';
  // A local fake of Bitcoin Core's RPC: no real network is used.
  const server = http.createServer((req, res) => {
    auth = req.headers.authorization || '';
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      const { method, params } = JSON.parse(body);
      const block = blocks.get(params[0]) || [...blocks.values()].find(b => b.hash === params[0]);
      res.setHeader('Content-Type', 'application/json');
      if (method === 'getblockhash' && !block) { res.statusCode = 500; return res.end(JSON.stringify({ result: null, error: { code: -8, message: 'Block height out of range' } })); }
      if (method === 'getblockhash') return res.end(JSON.stringify({ result: block.hash, error: null }));
      res.end(JSON.stringify({ result: { merkleroot: block.merkleRoot, time: block.time }, error: null }));
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}/`;
  try {
    // The test key is not in LOG_KEYS, so the signature cannot be checked: exit 2.
    const r = await run([file, '--bitcoin-rpc', url, '--rpc-cookie', cookie]);
    assert.equal(r.code, 2, r.stdout + r.stderr);
    assert.match(r.stdout, /^\? This receipt could not be checked completely: signed with a key this checker does not know; download the latest checker\./);
    assert.match(r.stdout, /✓ Bitcoin block 870000 confirms log summary 4\n/);
    assert.equal(auth, `Basic ${Buffer.from('__cookie__:secret').toString('base64')}`);

    const forged = JSON.parse(text);
    forged.records[0].entries[0].entry.nonce = '00'.repeat(16);
    fs.writeFileSync(file, JSON.stringify(forged));
    assert.equal((await run([file, '--bitcoin-rpc', url])).code, 1);
  } finally {
    server.close();
  }
  assert.equal((await run([])).code, 4, 'usage');
  assert.equal((await run([path.join(dir, 'missing.json')])).code, 4, 'unreadable file');
  assert.equal((await run([file, '--bitcoin-rpc', url, '--rpc-cookie', path.join(dir, 'nope')])).code, 4, 'bad cookie');
});

test('the command line checks a PDF on its own by fetching its public proof', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certverify-cli-pdf-'));
  // One %%EOF, at the end: the candidates are the whole file and the file without its final \n.
  const pdf = path.join(dir, 'document.pdf');
  fs.writeFileSync(pdf, '%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
  const receipt = path.join(dir, 'receipt.json');
  fs.writeFileSync(receipt, buildReceipt({ records: [{ recordId: 'rec-cli', fileHash: '', entries: [{ type: 'registered' }] }] }).text);

  // A local fake of CertVerify's receipt route: no real network is used.
  let answer = { status: 404, body: { error: 'not_registered' } };
  let requests = 0;
  const server = http.createServer((req, res) => {
    requests++;
    if (answer === 'close') return req.socket.destroy();
    res.statusCode = /^\/api\/log\/receipt\?hash=[0-9a-f]{64}$/.test(req.url) ? answer.status : 400;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(answer.body));
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${server.address().port}`;
  try {
    let r = await run([pdf, '--api', api]);
    assert.equal(r.code, 5, r.stdout + r.stderr);
    assert.equal(r.stdout, '✗ No record of this exact file at CertVerify. If it was changed in any way, even re-saved, its fingerprint no longer matches.\n');

    // The server closes the connection at once (a trailing slash on --api is removed).
    answer = 'close';
    r = await run([pdf, '--api', `${api}/`]);
    assert.equal(r.code, 7, r.stdout + r.stderr);
    assert.equal(r.stdout, '? Could not reach CertVerify to fetch the public proof: network error.\n');

    answer = { status: 404, body: { error: 'not_in_log_yet', code: 'CERT-AB12CD' } };
    r = await run([pdf, '--api', api]);
    assert.equal(r.code, 6, r.stdout + r.stderr);
    assert.match(r.stdout, /^– This file is registered as CERT-AB12CD, but its public proof is not ready yet/);

    // Usage errors never send a request.
    requests = 0;
    r = await run([receipt, '--api', api]);
    assert.equal(r.code, 4, '--api with a receipt');
    assert.match(r.stderr, /^--api works only with a PDF on its own\.\nUsage: /);
    r = await run([pdf, receipt]);
    assert.equal(r.code, 4, 'two files, the PDF first');
    assert.match(r.stderr, /^Give the receipt first: node cli\.js receipt\.json document\.pdf\nUsage: /);
    r = await run([pdf, '--api', 'ftp://northwind.example']);
    assert.equal(r.code, 4, '--api without http(s)');
    assert.match(r.stderr, /^--api needs an address starting with http:\/\/ or https:\/\/\.\nUsage: /);
    assert.equal(requests, 0);
  } finally {
    server.close();
  }
});
