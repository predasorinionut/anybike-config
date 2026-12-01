// Core logic of the config tool. Only Node built-ins plus ajv (schema validation).
import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify,
} from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const MANIFEST_SCHEMA_VERSION = 1;
const META_FILE = 'meta.json'; // build input, never published

// ---------- canonical JSON (the exact bytes that are signed) ----------

/**
 * Canonical JSON: object keys sorted by code point, no whitespace, UTF-8,
 * standard JSON string escaping. The manifest holds only ASCII strings and integers.
 */
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isInteger(value)) {
      throw new Error('canonical JSON allows integers only');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
}

// ---------- keys ----------

/** Private key: base64 of PKCS#8 DER. Public key: base64 of the raw 32 bytes. */
export function generateKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    publicKey: rawPublicKey(publicKey),
  };
}

function rawPublicKey(keyObject) {
  const x = keyObject.export({ format: 'jwk' }).x; // base64url, 32 bytes
  return Buffer.from(x, 'base64url').toString('base64');
}

function privateKeyObject(privateKeyB64) {
  return createPrivateKey({ key: Buffer.from(privateKeyB64.trim(), 'base64'), format: 'der', type: 'pkcs8' });
}

export function publicKeyFromPrivate(privateKeyB64) {
  return rawPublicKey(createPublicKey(privateKeyObject(privateKeyB64)));
}

function publicKeyObject(publicKeyB64) {
  const raw = Buffer.from(publicKeyB64.trim(), 'base64');
  if (raw.length !== 32) throw new Error('public key must be 32 raw bytes in base64');
  return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') }, format: 'jwk' });
}

// ---------- schemas ----------

async function loadAjv() {
  const { default: Ajv2020 } = await import('ajv/dist/2020.js');
  const { default: addFormats } = await import('ajv-formats');
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  addFormats(ajv);
  const dir = join(ROOT, 'schema');
  const validators = {};
  for (const f of readdirSync(dir).filter((n) => n.endsWith('.schema.json'))) {
    validators[f.replace('.schema.json', '')] = ajv.compile(JSON.parse(readFileSync(join(dir, f), 'utf8')));
  }
  return validators;
}

function formatErrors(file, validate) {
  return validate.errors.map((e) => `${file}: ${e.instancePath || '/'} ${e.message}`);
}

// ---------- source files ----------

function listFiles(dir, base = dir) {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...listFiles(full, base));
    else out.push(relative(base, full).split(sep).join('/'));
  }
  return out;
}

function schemaFor(path) {
  if (path === META_FILE) return { schema: 'meta' };
  if (path === 'fingerprints.json') return { schema: 'fingerprints' };
  if (path === 'unknown-bike-hints.json') return { schema: 'unknown-bike-hints' };
  if (path === 'features.json') return { schema: 'features' };
  let m = /^drivers\/([a-z0-9-]+)\.json$/.exec(path);
  if (m) return { schema: 'driver', nameField: 'id', name: m[1] };
  m = /^texts\/([a-z]{2})\.json$/.exec(path);
  if (m) return { schema: 'texts', nameField: 'lang', name: m[1] };
  return null;
}

/** Validates every source file; returns a list of error strings (empty when valid). */
export async function validateSources(configDir) {
  const validators = await loadAjv();
  const errors = [];
  const files = listFiles(configDir);
  for (const required of [META_FILE, 'fingerprints.json', 'features.json']) {
    if (!files.includes(required)) errors.push(`${required}: missing`);
  }
  for (const path of files) {
    const rule = schemaFor(path);
    if (!rule) { errors.push(`${path}: no schema for this path`); continue; }
    let data;
    try { data = JSON.parse(readFileSync(join(configDir, path), 'utf8')); } catch (e) {
      errors.push(`${path}: invalid JSON (${e.message})`); continue;
    }
    const validate = validators[rule.schema];
    if (!validate(data)) { errors.push(...formatErrors(path, validate)); continue; }
    if (rule.nameField && data[rule.nameField] !== rule.name) {
      errors.push(`${path}: "${rule.nameField}" must equal "${rule.name}"`);
    }
  }
  return errors;
}

// ---------- sign and verify ----------

/** Resolves a manifest path inside dir; throws when it would leave dir. */
export function resolveInside(dir, path) {
  if (!/^[a-z0-9-]+(\/[a-z0-9-]+)*\.json$/.test(path) || path === 'manifest.json') {
    throw new Error(`${path}: not an allowed file path`);
  }
  const base = resolve(dir);
  const full = resolve(base, path);
  if (!full.startsWith(base + sep)) throw new Error(`${path}: leaves the config directory`);
  return full;
}

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

/** Copies the publishable sources to outDir and writes the signed manifest.json. */
export async function signConfig({ configDir, outDir, privateKey, configVersion, now = new Date() }) {
  if (!privateKey) throw new Error('no private key given');
  if (!Number.isInteger(configVersion) || configVersion < 1) throw new Error('configVersion must be a positive integer');
  const errors = await validateSources(configDir);
  if (errors.length) throw new Error(`sources are invalid:\n${errors.join('\n')}`);
  if (resolve(outDir) === resolve(configDir)) throw new Error('output directory must differ from the sources');

  const meta = JSON.parse(readFileSync(join(configDir, META_FILE), 'utf8'));
  rmSync(outDir, { recursive: true, force: true });
  const files = {};
  for (const path of listFiles(configDir).filter((p) => p !== META_FILE)) {
    mkdirSync(dirname(join(outDir, path)), { recursive: true });
    cpSync(join(configDir, path), join(outDir, path));
    const bytes = readFileSync(join(outDir, path));
    files[path] = { sha256: sha256(bytes), size: bytes.length };
  }
  const unsigned = {
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    configVersion,
    minAppVersion: meta.minAppVersion,
    generatedAt: now.toISOString(),
    keyId: meta.keyId,
    files,
  };
  const signature = sign(null, Buffer.from(canonicalize(unsigned), 'utf8'), privateKeyObject(privateKey)).toString('base64');
  const manifest = { ...unsigned, signature };
  writeFileSync(join(outDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

/** Checks a published directory the way the app does; returns error strings. */
export async function verifyDist(dir, publicKey) {
  const validators = await loadAjv();
  const errors = [];
  let manifest;
  try { manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')); } catch (e) {
    return [`manifest.json: unreadable (${e.message})`];
  }
  if (!validators.manifest(manifest)) return formatErrors('manifest.json', validators.manifest);

  const { signature, ...unsigned } = manifest;
  const ok = verify(null, Buffer.from(canonicalize(unsigned), 'utf8'), publicKeyObject(publicKey), Buffer.from(signature, 'base64'));
  if (!ok) return ['manifest.json: signature does not match the public key'];

  for (const [path, entry] of Object.entries(manifest.files)) {
    let full;
    try { full = resolveInside(dir, path); } catch (e) { errors.push(e.message); continue; }
    if (!existsSync(full)) { errors.push(`${path}: listed in the manifest but missing`); continue; }
    const bytes = readFileSync(full);
    if (sha256(bytes) !== entry.sha256 || bytes.length !== entry.size) errors.push(`${path}: hash differs from the manifest`);
  }
  for (const path of listFiles(dir)) {
    if (path !== 'manifest.json' && !(path in manifest.files)) errors.push(`${path}: present but not in the manifest`);
  }
  return errors;
}
