#!/usr/bin/env node
/**
 * Fail-Closed Triple Post-Quantum Seal Verifier (Ed25519 + NIST FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s)
 * Zero external npm dependencies; uses Node.js built-in OpenSSL >= 3.5 crypto + public-key-only root_trust_bundle.json.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const DEFAULT_TRUST = path.join(__dirname, 'root_trust_bundle.json');
const MERKLE_CHUNK_BYTES = 64 * 1024 * 1024;

function canonicalJson(value) {
  const normalize = (v) => {
    if (v === null || typeof v !== 'object') return v;
    if (Array.isArray(v)) return v.map(normalize);
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== undefined) out[k] = normalize(v[k]);
    }
    return out;
  };
  return JSON.stringify(normalize(value)).replace(/\r\n/g, '\n') + '\n';
}

function sha3Hex(bufOrStr) {
  return crypto.createHash('sha3-256').update(bufOrStr).digest('hex');
}

function computeFileMerkleSha3(filePath) {
  const st = fs.statSync(filePath);
  const totalBytes = st.size;
  if (totalBytes === 0) {
    const emptyHash = sha3Hex(Buffer.alloc(0));
    const leaf = sha3Hex(Buffer.concat([Buffer.from('SC2-LEAF-V2|0|'), Buffer.from(emptyHash, 'hex')]));
    return { sizeBytes: 0, chunkBytes: MERKLE_CHUNK_BYTES, chunkCount: 1, sha3_256: emptyHash, merkleRootSha3: leaf };
  }

  const fd = fs.openSync(filePath, 'r');
  const fullHasher = crypto.createHash('sha3-256');
  const leaves = [];
  const buf = Buffer.alloc(Math.min(MERKLE_CHUNK_BYTES, Math.max(65536, totalBytes)));
  let pos = 0;
  let chunkIdx = 0;

  try {
    while (pos < totalBytes) {
      let chunkFill = 0;
      const chunkHasher = crypto.createHash('sha3-256');
      while (chunkFill < MERKLE_CHUNK_BYTES && pos < totalBytes) {
        const toRead = Math.min(buf.length, MERKLE_CHUNK_BYTES - chunkFill, totalBytes - pos);
        const n = fs.readSync(fd, buf, 0, toRead, pos);
        if (n <= 0) break;
        const slice = buf.subarray(0, n);
        fullHasher.update(slice);
        chunkHasher.update(slice);
        pos += n;
        chunkFill += n;
      }
      const chunkDigest = chunkHasher.digest();
      leaves.push(sha3Hex(Buffer.concat([Buffer.from(`SC2-LEAF-V2|${chunkIdx}|`), chunkDigest])));
      chunkIdx++;
    }
  } finally {
    buf.fill(0);
    fs.closeSync(fd);
  }

  let level = leaves;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = Buffer.from(level[i], 'hex');
      const right = Buffer.from(level[i + 1] || level[i], 'hex');
      next.push(sha3Hex(Buffer.concat([Buffer.from('SC2-NODE-V2|'), left, right])));
    }
    level = next;
  }

  return {
    sizeBytes: totalBytes,
    chunkBytes: MERKLE_CHUNK_BYTES,
    chunkCount: leaves.length,
    sha3_256: fullHasher.digest('hex'),
    merkleRootSha3: level[0],
  };
}

function buildCanonicalSealDigest(meta) {
  const payload = canonicalJson({
    schema: 'sc2_triple_pq_seal_v2',
    artifactName: meta.artifactName,
    sizeBytes: meta.sizeBytes,
    chunkBytes: meta.chunkBytes,
    chunkCount: meta.chunkCount,
    sha3_256: meta.sha3_256,
    merkleRootSha3: meta.merkleRootSha3,
    keyId: meta.keyId,
  });
  return crypto.createHash('sha3-256').update('SC2-TRIPLE-PQ-WITNESS-V2|').update(payload).digest();
}

function loadPinnedTrustBundle(trustPath) {
  const raw = JSON.parse(fs.readFileSync(trustPath, 'utf8'));
  if (raw.schema !== 'sc2_root_trust_bundle_v2') {
    throw new Error(`Unsupported trust bundle schema: ${raw.schema}`);
  }
  const pubs = raw.publicKeysDerB64 || {};
  if (!pubs.ed25519PubB64 || !pubs.mlDsa87PubB64 || !pubs.slhDsaShake256sPubB64) {
    throw new Error('Trust bundle missing required Ed25519 / ML-DSA-87 / SLH-DSA-SHAKE-256s SPKI keys.');
  }
  const derivedKeyId = sha3Hex(canonicalJson(pubs)).slice(0, 24);
  if (raw.keyId !== derivedKeyId) {
    throw new Error(`Trust bundle keyId self-hash mismatch: expected ${derivedKeyId}, got ${raw.keyId}`);
  }
  let edPub, mlPub, slhPub;
  try {
    edPub = crypto.createPublicKey({ key: Buffer.from(pubs.ed25519PubB64, 'base64'), format: 'der', type: 'spki' });
    mlPub = crypto.createPublicKey({ key: Buffer.from(pubs.mlDsa87PubB64, 'base64'), format: 'der', type: 'spki' });
    slhPub = crypto.createPublicKey({ key: Buffer.from(pubs.slhDsaShake256sPubB64, 'base64'), format: 'der', type: 'spki' });
  } catch (err) {
    throw new Error(
      `OpenSSL PQ key support unavailable (Node ${process.version}, OpenSSL ${process.versions.openssl}). Requires Node >= 24 with OpenSSL >= 3.5 for ML-DSA-87 & SLH-DSA-SHAKE-256s. Details: ${err.message}`
    );
  }
  return { keyId: raw.keyId, edPub, mlPub, slhPub };
}

function verifyOneFile(filePath, trust) {
  const sealPath = `${filePath}.pq_seal.json`;
  if (!fs.existsSync(filePath)) return { ok: false, reason: 'missing_artifact_file' };
  if (!fs.existsSync(sealPath)) return { ok: false, reason: 'missing_pq_seal_file' };

  const seal = JSON.parse(fs.readFileSync(sealPath, 'utf8'));
  if (seal.schema !== 'sc2_triple_pq_seal_v2') return { ok: false, reason: 'unsupported_seal_schema' };
  if (seal.keyId !== trust.keyId) return { ok: false, reason: `untrusted_key_id:${seal.keyId}` };
  if (!seal.signatures?.ed25519SigB64 || !seal.signatures?.mlDsa87SigB64 || !seal.signatures?.slhDsaShake256sSigB64) {
    return { ok: false, reason: 'missing_triple_pq_signature_component' };
  }

  const hashes = computeFileMerkleSha3(filePath);
  if (hashes.sizeBytes !== seal.sizeBytes || hashes.sha3_256 !== seal.sha3_256 || hashes.merkleRootSha3 !== seal.merkleRootSha3) {
    return { ok: false, reason: 'sha3_or_merkle_mismatch' };
  }

  const witnessDigest = buildCanonicalSealDigest({
    artifactName: path.basename(filePath),
    sizeBytes: hashes.sizeBytes,
    chunkBytes: hashes.chunkBytes,
    chunkCount: hashes.chunkCount,
    sha3_256: hashes.sha3_256,
    merkleRootSha3: hashes.merkleRootSha3,
    keyId: trust.keyId,
  });

  if (seal.witnessDigestSha3 && seal.witnessDigestSha3 !== witnessDigest.toString('hex')) {
    return { ok: false, reason: 'witness_digest_mismatch' };
  }

  const ed25519Ok = crypto.verify(null, witnessDigest, trust.edPub, Buffer.from(seal.signatures.ed25519SigB64, 'base64'));
  const mlDsa87Ok = crypto.verify(null, witnessDigest, trust.mlPub, Buffer.from(seal.signatures.mlDsa87SigB64, 'base64'));
  const slhDsaOk = crypto.verify(null, witnessDigest, trust.slhPub, Buffer.from(seal.signatures.slhDsaShake256sSigB64, 'base64'));
  const ok = Boolean(ed25519Ok && mlDsa87Ok && slhDsaOk);

  return {
    ok,
    reason: ok ? 'verified_triple_pq_bit_exact' : 'signature_verification_failed',
    ed25519Ok,
    mlDsa87Ok,
    slhDsaOk,
    sha3_256: hashes.sha3_256,
    sizeBytes: hashes.sizeBytes,
  };
}

function findSealedFiles(dir) {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      out.push(...findSealedFiles(full));
    } else if (ent.name.endsWith('.pq_seal.json')) {
      out.push(full.slice(0, -'.pq_seal.json'.length));
    }
  }
  return out.sort();
}

function main() {
  const args = process.argv.slice(2);
  let targetFile = null;
  let trustPath = DEFAULT_TRUST;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--file' && i + 1 < args.length) targetFile = path.resolve(args[++i]);
    else if (args[i] === '--trust' && i + 1 < args.length) trustPath = path.resolve(args[++i]);
  }

  const trust = loadPinnedTrustBundle(trustPath);
  const targets = targetFile ? [targetFile] : findSealedFiles(PKG_ROOT);
  if (targets.length === 0) {
    console.error('No *.pq_seal.json files found to verify.');
    process.exit(1);
  }

  console.log(`V-Laut Triple-PQ Verifier | Node ${process.version} | OpenSSL ${process.versions.openssl} | KeyId ${trust.keyId}`);
  let passed = 0;
  let failed = 0;
  for (const fp of targets) {
    const res = verifyOneFile(fp, trust);
    const label = targetFile ? path.basename(fp) : path.relative(PKG_ROOT, fp).replace(/\\/g, '/');
    if (res.ok) {
      passed++;
      console.log(`  [PASS] ${label} | Ed25519=OK ML-DSA-87=OK SLH-DSA-256s=OK | SHA3=${res.sha3_256.slice(0, 16)}...`);
    } else {
      failed++;
      console.error(`  [FAIL] ${label} | reason=${res.reason}`);
    }
  }

  console.log(`Summary: ${passed}/${targets.length} Triple-PQ seals verified bit-exact (${failed} failed).`);
  if (failed > 0 || passed === 0) process.exit(1);
}

main();
