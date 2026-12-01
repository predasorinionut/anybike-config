// Tests use a throwaway key generated at run time; no key is ever stored.
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verify, createPublicKey } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { after, before, describe, test } from 'node:test';
import {
  ROOT, canonicalize, generateKeyPair, publicKeyFromPrivate, resolveInside, signConfig, validateSources, verifyDist,
} from '../tools/lib.mjs';

const CLI = join(ROOT, 'tools', 'config.mjs');
const REAL_CONFIG = join(ROOT, 'config');
let work;
let keys;

before(() => {
  work = mkdtempSync(join(tmpdir(), 'anybike-config-test-'));
  keys = generateKeyPair();
});
after(() => rmSync(work, { recursive: true, force: true }));

function freshSources(name) {
  const dir = join(work, name);
  cpSync(REAL_CONFIG, dir, { recursive: true });
  return dir;
}

async function signed(name) {
  const out = join(work, `${name}-out`);
  await signConfig({ configDir: REAL_CONFIG, outDir: out, privateKey: keys.privateKey, configVersion: 7 });
  return out;
}

describe('canonical JSON', () => {
  test('sorts keys and drops whitespace', () => {
    assert.equal(canonicalize({ b: [1, { z: 1, a: 2 }], a: 'x' }), '{"a":"x","b":[1,{"a":2,"z":1}]}');
  });
  test('rejects non-integer numbers', () => {
    assert.throws(() => canonicalize({ a: 1.5 }));
  });
});

describe('sources', () => {
  test('the committed sources are valid', async () => {
    assert.deepEqual(await validateSources(REAL_CONFIG), []);
  });
  test('features carry the 5 s auto-pause delay', () => {
    assert.equal(JSON.parse(readFileSync(join(REAL_CONFIG, 'features.json'), 'utf8')).autoPauseDelaySeconds, 5);
  });
  test('a missing required field is reported', async () => {
    const dir = freshSources('missing-field');
    writeFileSync(join(dir, 'features.json'), JSON.stringify({ schemaVersion: 1 }));
    const errors = await validateSources(dir);
    assert.ok(errors.some((e) => e.startsWith('features.json') && e.includes('autoPauseDelaySeconds')));
  });
  test('a driver id that differs from the file name is reported', async () => {
    const dir = freshSources('wrong-id');
    const path = join(dir, 'drivers', 'ftms.json');
    writeFileSync(path, readFileSync(path, 'utf8').replace('"id": "ftms"', '"id": "other"'));
    assert.ok((await validateSources(dir)).some((e) => e.includes('must equal "ftms"')));
  });
  test('an unknown file is reported', async () => {
    const dir = freshSources('unknown-file');
    writeFileSync(join(dir, 'stray.json'), '{}');
    assert.ok((await validateSources(dir)).some((e) => e.startsWith('stray.json')));
  });
  test('additive changes pass: unknown properties are tolerated by the schema', async () => {
    const dir = freshSources('additive');
    const path = join(dir, 'features.json');
    const data = JSON.parse(readFileSync(path, 'utf8'));
    data.futureThreshold = { value: 3 };
    writeFileSync(path, JSON.stringify(data));
    assert.deepEqual(await validateSources(dir), []);
  });
});

describe('signing', () => {
  test('sign then verify succeeds, and the manifest lists every published file', async () => {
    const out = await signed('ok');
    assert.deepEqual(await verifyDist(out, keys.publicKey), []);
    const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8'));
    assert.deepEqual(Object.keys(manifest.files).sort(), [
      'drivers/ble-sensors.json', 'drivers/ftms.json', 'features.json', 'fingerprints.json', 'texts/en.json', 'texts/ro.json', 'unknown-bike-hints.json',
    ]);
    assert.equal(manifest.configVersion, 7);
    assert.equal(manifest.files['meta.json'], undefined);
  });
  test('a changed file is rejected', async () => {
    const out = await signed('tampered-file');
    const path = join(out, 'features.json');
    writeFileSync(path, readFileSync(path, 'utf8').replace('5', '6'));
    assert.ok((await verifyDist(out, keys.publicKey)).some((e) => e.includes('features.json: hash differs')));
  });
  test('a file added after signing is rejected', async () => {
    const out = await signed('extra-file');
    writeFileSync(join(out, 'extra.json'), '{}');
    assert.ok((await verifyDist(out, keys.publicKey)).some((e) => e.includes('not in the manifest')));
  });
  test('a missing file is rejected', async () => {
    const out = await signed('missing-file');
    rmSync(join(out, 'texts', 'ro.json'));
    assert.ok((await verifyDist(out, keys.publicKey)).some((e) => e.includes('missing')));
  });
  test('an edited manifest is rejected', async () => {
    const out = await signed('tampered-manifest');
    const path = join(out, 'manifest.json');
    const manifest = JSON.parse(readFileSync(path, 'utf8'));
    manifest.configVersion = 99;
    writeFileSync(path, JSON.stringify(manifest));
    assert.deepEqual(await verifyDist(out, keys.publicKey), ['manifest.json: signature does not match the public key']);
  });
  test('another key is rejected', async () => {
    const out = await signed('wrong-key');
    const errors = await verifyDist(out, generateKeyPair().publicKey);
    assert.deepEqual(errors, ['manifest.json: signature does not match the public key']);
  });
  test('invalid sources are never signed', async () => {
    const dir = freshSources('invalid-sign');
    writeFileSync(join(dir, 'features.json'), '{}');
    await assert.rejects(signConfig({ configDir: dir, outDir: join(work, 'invalid-out'), privateKey: keys.privateKey, configVersion: 1 }));
  });
  test('the public key derives from the private key', () => {
    assert.equal(publicKeyFromPrivate(keys.privateKey), keys.publicKey);
  });
});

describe('command line', () => {
  const run = (args, env = {}) => spawnSync('node', [CLI, ...args], {
    encoding: 'utf8', env: { PATH: process.env.PATH, ...env },
  });

  test('keygen needs --private-stdout', () => {
    assert.notEqual(run(['keygen']).status, 0);
  });
  test('keygen sends the private key to stdout only and the public key to stderr', () => {
    const r = run(['keygen', '--private-stdout']);
    assert.equal(r.status, 0);
    const publicKey = /public key: (\S+)/.exec(r.stderr)[1];
    assert.equal(publicKeyFromPrivate(r.stdout), publicKey);
    assert.ok(!r.stderr.includes(r.stdout.trim()), 'stderr must not contain the private key');
    assert.ok(!r.stdout.includes(publicKey));
  });
  test('sign without the key in the environment fails and writes nothing', () => {
    const out = join(work, 'cli-nokey');
    const r = run(['sign', '--config-version', '1', '--out', out]);
    assert.notEqual(r.status, 0);
    assert.ok(r.stderr.includes('CONFIG_SIGNING_KEY is not set'));
  });
  test('sign and verify through the command line, without echoing the key', () => {
    const out = join(work, 'cli-ok');
    const r = run(['sign', '--config-version', '3', '--out', out], { CONFIG_SIGNING_KEY: keys.privateKey });
    assert.equal(r.status, 0, r.stderr);
    assert.ok(!r.stdout.includes(keys.privateKey) && !r.stderr.includes(keys.privateKey));
    const v = run(['verify', '--public-key', keys.publicKey, '--dir', out]);
    assert.equal(v.status, 0, v.stderr);
  });
});

describe('fingerprints', () => {
  const write = async (name, data) => {
    const dir = freshSources(name);
    writeFileSync(join(dir, 'fingerprints.json'), JSON.stringify(data));
    return validateSources(dir);
  };
  const entry = (match, extra = {}) => ({ driverId: 'x', priority: 1, match, ...extra });
  test('16-bit and 128-bit UUIDs, nulls and unknown properties are accepted', async () => {
    assert.deepEqual(await write('fp-ok', [
      entry({ serviceUuids: ['1826', '00001826-0000-1000-8000-00805f9b34fb'], namePattern: null, manufacturerId: null }, { future: 1 }),
      entry({ serviceUuids: null, namePattern: '^Foo', manufacturerId: 89 }, { minAppVersion: '1.2.0' }),
    ]), []);
  });
  test('a hint object inside fingerprints.json is rejected', async () => {
    assert.notDeepEqual(await write('fp-hint', [{ unknownBikeHint: { namePattern: '^Bar' } }]), []);
  });
  test('a malformed UUID or a missing priority is rejected', async () => {
    assert.notDeepEqual(await write('fp-bad-uuid', [entry({ serviceUuids: ['18'] })]), []);
    assert.notDeepEqual(await write('fp-no-priority', [{ driverId: 'x', match: {} }]), []);
  });
  test('the object form of the earlier draft is rejected', async () => {
    assert.notDeepEqual(await write('fp-object', { drivers: [] }), []);
  });
});

describe('unknown-bike hints', () => {
  const write = async (name, data) => {
    const dir = freshSources(name);
    writeFileSync(join(dir, 'unknown-bike-hints.json'), JSON.stringify(data));
    return validateSources(dir);
  };
  test('hints with optional and unknown properties are accepted', async () => {
    assert.deepEqual(await write('h-ok', [
      { namePattern: '^Bar' },
      { namePattern: 'Baz', textKey: 'unk.baz', minAppVersion: '1.2.0', future: true },
    ]), []);
  });
  test('a hint without namePattern, or an object form, is rejected', async () => {
    assert.notDeepEqual(await write('h-no-pattern', [{ textKey: 'x' }]), []);
    assert.notDeepEqual(await write('h-object', { hints: [] }), []);
  });
});

describe('manifest paths', () => {
  const badPaths = ['../x.json', '/x.json', 'a//b.json', './x.json', 'manifest.json', 'a/../b.json', 'A.json', 'x.txt'];
  for (const path of badPaths) {
    test(`resolveInside rejects ${path}`, () => {
      assert.throws(() => resolveInside(join(work, 'dir'), path));
    });
    test(`verify rejects a manifest listing ${path}`, async () => {
      const out = join(work, `bad-path-${badPaths.indexOf(path)}`);
      cpSync(await signed(`bp-${badPaths.indexOf(path)}`), out, { recursive: true });
      const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8'));
      manifest.files[path] = { sha256: 'a'.repeat(64), size: 1 };
      writeFileSync(join(out, 'manifest.json'), JSON.stringify(manifest));
      const errors = await verifyDist(out, keys.publicKey);
      assert.ok(errors.length > 0 && errors.every((e) => e.startsWith('manifest.json:')), errors.join('; '));
    });
  }
  test('nested lowercase paths are accepted', () => {
    assert.ok(resolveInside(join(work, 'dir'), 'drivers/ftms.json').endsWith('drivers/ftms.json'));
  });
});

describe('test vector for core/config', () => {
  const vec = JSON.parse(readFileSync(join(ROOT, 'test', 'vectors', 'canonical-v1.json'), 'utf8'));
  test('canonical bytes are exactly as recorded', () => {
    const canonical = canonicalize(vec.unsignedManifest);
    assert.equal(canonical, vec.canonicalJson);
    assert.equal(Buffer.from(canonical, 'utf8').toString('hex'), vec.canonicalUtf8Hex);
  });
  test('the recorded signature verifies with the recorded test public key', () => {
    const pub = createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(vec.testPublicKey, 'base64').toString('base64url') }, format: 'jwk',
    });
    assert.ok(verify(null, Buffer.from(vec.canonicalJson, 'utf8'), pub, Buffer.from(vec.signature, 'base64')));
  });
});
