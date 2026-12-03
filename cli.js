#!/usr/bin/env node
// The CertVerify proof checker on the command line (Node 18 or later, no dependencies).
//
//   node cli.js document.pdf [--api URL]
//   node cli.js receipt.json [document.pdf]
//   either form, plus: --bitcoin-rpc URL [--rpc-user NAME --rpc-password PASSWORD | --rpc-cookie PATH]
//   The PDF form sends only the file's SHA-256 fingerprint to CertVerify (or to the --api address).
//
// Prints the same lines as the checker page. Exit code: 0 valid, 1 NOT valid, 2 could not be
// checked completely, 3 nothing anchored yet, 4 usage error or unreadable file, 5 no record of
// this file, 6 proof not ready yet, 7 could not reach CertVerify.

import fs from 'node:fs';
import crypto from 'node:crypto';
import { verify } from './src/verify.js';
import { createExplorerLookup, createNodeLookup } from './src/explorers.js';
import { fetchReceiptForPdf } from './src/lookup.js';
import { LOG_KEYS, CERTVERIFY_API } from './src/config.js';

const USAGE = 'Usage: node cli.js document.pdf [--api URL] | node cli.js receipt.json [document.pdf]   (both forms also take --bitcoin-rpc URL [--rpc-user NAME --rpc-password PASSWORD | --rpc-cookie PATH])';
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
  if (a === '--api') {
    // A missing value is reported with the other --api checks, after the form.
    opts[a] = i + 1 < args.length ? args[++i] : '';
  } else if (a === '--bitcoin-rpc' || a === '--rpc-user' || a === '--rpc-password' || a === '--rpc-cookie') {
    if (i + 1 >= args.length) fail(`${a} needs a value.\n${USAGE}`);
    opts[a] = args[++i];
  } else if (a.startsWith('--')) {
    fail(`Unknown option ${a}.\n${USAGE}`);
  } else {
    files.push(a);
  }
}

// Every argument is checked before any network request, in this order: the form, --api, then
// --bitcoin-rpc and its options.
if (files.length < 1 || files.length > 2) fail(USAGE);
let firstBytes;
let pdfBytes;
try {
  firstBytes = new Uint8Array(fs.readFileSync(files[0]));
} catch (err) {
  fail(`Could not read ${files[0]}: ${err.message}`);
}
const startsAsPdf = Buffer.from(firstBytes.subarray(0, 5)).toString('latin1') === '%PDF-';
if (files.length === 2 && startsAsPdf) fail(`Give the receipt first: node cli.js receipt.json document.pdf\n${USAGE}`);
const pdfForm = files.length === 1 && startsAsPdf;
if (files[1]) {
  try {
    pdfBytes = new Uint8Array(fs.readFileSync(files[1]));
  } catch (err) {
    fail(`Could not read ${files[1]}: ${err.message}`);
  }
}

let apiBase = CERTVERIFY_API;
let source = 'CertVerify';
if (opts['--api'] !== undefined) {
  if (!/^https?:\/\//.test(opts['--api'])) fail(`--api needs an address starting with http:// or https://.\n${USAGE}`);
  if (!pdfForm) fail(`--api works only with a PDF on its own.\n${USAGE}`);
  apiBase = opts['--api'].replace(/\/+$/, '');
  source = apiBase;
}

if (!opts['--bitcoin-rpc'] && (opts['--rpc-user'] || opts['--rpc-password'] || opts['--rpc-cookie'])) fail(`The RPC options need --bitcoin-rpc.\n${USAGE}`);
if (opts['--rpc-cookie'] && (opts['--rpc-user'] || opts['--rpc-password'])) fail(`Give either --rpc-cookie or --rpc-user and --rpc-password.\n${USAGE}`);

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

const lines = [];
let text;
if (pdfForm) {
  // The PDF on its own: fetch its receipt by fingerprint, then check it with the PDF.
  pdfBytes = firstBytes;
  const found = await fetchReceiptForPdf(pdfBytes, { sha256: nodeSha256, apiBase, fetchFn: fetch });
  if (found.kind === 'not_registered') {
    console.log('✗ No record of this exact file at CertVerify. If it was changed in any way, even re-saved, its fingerprint no longer matches.');
    process.exit(5);
  }
  if (found.kind === 'not_in_log_yet') {
    console.log(`– This file is registered as ${found.code === null ? 'this document' : found.code}, but its public proof is not ready yet: the public log is published once a day. Check again within a day.`);
    process.exit(6);
  }
  if (found.kind === 'unreachable') {
    console.log(`? Could not reach CertVerify to fetch the public proof: ${found.reason}.`);
    process.exit(7);
  }
  text = found.text;
  let code = null;
  try {
    const c = JSON.parse(text).code;
    if (typeof c === 'string') code = c;
  } catch {}
  lines.push(`Public proof fetched from ${source} for ${code === null ? 'this document' : code}.`);
} else {
  text = Buffer.from(firstBytes).toString('utf8');
}

const result = await verify(text, { pdfBytes, lookupBlock, sha256: nodeSha256, keys: LOG_KEYS, verifySignature: nodeVerifySignature });
lines.push(...result.lines);
console.log(lines.join('\n'));
process.exit({ valid: 0, invalid: 1, incomplete: 2, nothing_anchored: 3 }[result.verdict]);
