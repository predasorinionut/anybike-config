#!/usr/bin/env node
// Command line of the config tool. See README.md.
import { resolve } from 'node:path';
import {
  ROOT, generateKeyPair, publicKeyFromPrivate, signConfig, validateSources, verifyDist,
} from './lib.mjs';

const USAGE = `usage:
  config.mjs validate [--config config]
  config.mjs keygen --private-stdout          (pipe stdout into "gh secret set"; public key goes to stderr)
  config.mjs sign --config-version N [--config config] [--out dist]   (private key in env CONFIG_SIGNING_KEY)
  config.mjs public-key                       (prints the public key of env CONFIG_SIGNING_KEY)
  config.mjs verify --public-key BASE64 [--dir dist]`;

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    if (!argv[i].startsWith('--')) throw new Error(`unexpected argument ${argv[i]}`);
    const key = argv[i].slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) opts[key] = true;
    else { opts[key] = next; i++; }
  }
  return opts;
}

function privateKeyFromEnv() {
  const key = process.env.CONFIG_SIGNING_KEY;
  if (!key || !key.trim()) throw new Error('CONFIG_SIGNING_KEY is not set');
  return key;
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  const opts = parseArgs(rest);
  switch (command) {
    case 'validate': {
      const errors = await validateSources(resolve(ROOT, opts.config ?? 'config'));
      if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
      console.log('config sources are valid');
      return;
    }
    case 'keygen': {
      if (!opts['private-stdout']) throw new Error('refusing to run without --private-stdout; the private key is never written to a file');
      if (process.stdout.isTTY) throw new Error('refusing to print the private key to a terminal; pipe stdout into "gh secret set"');
      const { privateKey, publicKey } = generateKeyPair();
      process.stdout.write(privateKey);
      process.stderr.write(`public key: ${publicKey}\n`);
      return;
    }
    case 'public-key': {
      console.log(publicKeyFromPrivate(privateKeyFromEnv()));
      return;
    }
    case 'sign': {
      const configVersion = Number(opts['config-version']);
      const manifest = await signConfig({
        configDir: resolve(ROOT, opts.config ?? 'config'),
        outDir: resolve(ROOT, opts.out ?? 'dist'),
        privateKey: privateKeyFromEnv(),
        configVersion,
      });
      console.log(`signed config version ${manifest.configVersion} with ${Object.keys(manifest.files).length} files`);
      return;
    }
    case 'verify': {
      if (typeof opts['public-key'] !== 'string') throw new Error('--public-key is required');
      const errors = await verifyDist(resolve(ROOT, opts.dir ?? 'dist'), opts['public-key']);
      if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
      console.log('manifest signature and file hashes are valid');
      return;
    }
    default:
      console.error(USAGE);
      process.exit(2);
  }
}

main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
