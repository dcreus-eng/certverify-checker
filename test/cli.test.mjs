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
