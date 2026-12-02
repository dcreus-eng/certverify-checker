#!/usr/bin/env node
// The CertVerify proof checker on the command line (Node 18 or later, no dependencies).
//
//   node cli.js receipt.json [document.pdf]
//   node cli.js receipt.json [document.pdf] --bitcoin-rpc URL [--rpc-user NAME --rpc-password PASSWORD | --rpc-cookie PATH]
//
// Prints the same lines as the checker page. Exit code: 0 valid, 1 NOT valid, 2 could not be
// checked completely, 3 nothing anchored yet, 4 usage error or unreadable file.

import fs from 'node:fs';
import crypto from 'node:crypto';
import { verify } from './src/verify.js';
import { createExplorerLookup, createNodeLookup } from './src/explorers.js';
import { LOG_KEYS } from './src/config.js';

const USAGE = 'Usage: node cli.js receipt.json [document.pdf] [--bitcoin-rpc URL [--rpc-user NAME --rpc-password PASSWORD | --rpc-cookie PATH]]';
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function fail(message) {
  console.error(message);
  process.exit(4);
}

/** SHA-256 on node:crypto, the same shape as src/sha256.js. */
const nodeSha256 = (bytes) => new Uint8Array(crypto.createHash('sha256').update(bytes).digest());

/** Ed25519 on node:crypto: the raw key wrapped in the fixed SPKI prefix. Never rejects. */
async function nodeVerifySignature(publicKeyRaw, message, signature) {
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyRaw)]), format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(message), key, Buffer.from(signature));
  } catch {
    return false;
  }
}

const args = process.argv.slice(2);
const files = [];
const opts = {};
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--bitcoin-rpc' || a === '--rpc-user' || a === '--rpc-password' || a === '--rpc-cookie') {
    if (i + 1 >= args.length) fail(`${a} needs a value.\n${USAGE}`);
    opts[a] = args[++i];
  } else if (a.startsWith('--')) {
    fail(`Unknown option ${a}.\n${USAGE}`);
  } else {
    files.push(a);
  }
}
if (files.length < 1 || files.length > 2) fail(USAGE);
if (!opts['--bitcoin-rpc'] && (opts['--rpc-user'] || opts['--rpc-password'] || opts['--rpc-cookie'])) fail(`The RPC options need --bitcoin-rpc.\n${USAGE}`);
if (opts['--rpc-cookie'] && (opts['--rpc-user'] || opts['--rpc-password'])) fail(`Give either --rpc-cookie or --rpc-user and --rpc-password.\n${USAGE}`);

let text;
let pdfBytes;
try {
  text = fs.readFileSync(files[0], 'utf8');
} catch (err) {
  fail(`Could not read ${files[0]}: ${err.message}`);
}
if (files[1]) {
  try {
    pdfBytes = new Uint8Array(fs.readFileSync(files[1]));
  } catch (err) {
    fail(`Could not read ${files[1]}: ${err.message}`);
  }
}

let lookupBlock = createExplorerLookup();
if (opts['--bitcoin-rpc']) {
  let url;
  try {
    url = new URL(opts['--bitcoin-rpc']);
  } catch {
    fail(`--bitcoin-rpc must be a URL, for example the address of your node's RPC port.\n${USAGE}`);
  }
  if (url.username || url.password) fail('Give the node\'s address without credentials; use --rpc-user and --rpc-password, or --rpc-cookie.');
  let credentials = '';
  if (opts['--rpc-cookie']) {
    try {
      credentials = fs.readFileSync(opts['--rpc-cookie'], 'utf8').trim();
    } catch (err) {
      fail(`Could not read the RPC cookie ${opts['--rpc-cookie']}: ${err.message}`);
    }
    if (!credentials.includes(':')) fail(`The RPC cookie ${opts['--rpc-cookie']} is not a user:password file.`);
  } else if (opts['--rpc-user'] || opts['--rpc-password']) {
    credentials = `${opts['--rpc-user'] || ''}:${opts['--rpc-password'] || ''}`;
  }
  lookupBlock = createNodeLookup({
    url: url.href,
    authorization: credentials ? `Basic ${Buffer.from(credentials).toString('base64')}` : undefined,
  });
}

const result = await verify(text, { pdfBytes, lookupBlock, sha256: nodeSha256, keys: LOG_KEYS, verifySignature: nodeVerifySignature });
console.log(result.lines.join('\n'));
process.exit({ valid: 0, invalid: 1, incomplete: 2, nothing_anchored: 3 }[result.verdict]);
