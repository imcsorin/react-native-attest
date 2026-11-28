// Starts the verify server and Metro, then builds, installs and launches the
// example app on a device, ready to tap "Verify with server".
//
//   yarn example demo:ios [--device <udid>]   real iPhone (USB or Wi-Fi)
//   yarn example demo:android                 Android emulator or device
//
// Verdicts are printed here as they arrive. Ctrl+C stops what this started.

/* global AbortSignal */

import { execFileSync, spawn } from 'node:child_process';
import {
  createWriteStream,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

const APP_DIR = realpathSync(path.resolve(import.meta.dirname, '..'));
const SERVER_DIR = path.resolve(APP_DIR, '../server');
const LOG_DIR = path.join(APP_DIR, 'node_modules/.cache/attest-demo');
const SERVER_PORT = 3000;
// 8081 is React Native's default; later ports are used when another project's
// Metro already holds it.
const METRO_PORTS = [8081, 8082, 8083, 8084];
const IOS = {
  workspace: 'ios/AttestExample.xcworkspace',
  scheme: 'AttestExample',
  derivedData: 'ios/build',
};

const children = [];
const [platform, ...rest] = process.argv.slice(2);
const flag = (name) => {
  const i = rest.indexOf(name);
  return i >= 0 ? rest[i + 1] : undefined;
};

mkdirSync(LOG_DIR, { recursive: true });
process.on('SIGINT', () => stop(130));
process.on('SIGTERM', () => stop(143));

try {
  if (platform === 'ios') await demoIos();
  else if (platform === 'android') await demoAndroid();
  else {
    console.error('Usage: demo.mjs ios [--device <udid>] | android');
    process.exit(1);
  }
} catch (e) {
  console.error(`\n\x1b[31m${e.message}\x1b[0m`);
  stop(1);
}

async function demoIos() {
  if (!existsSync(path.join(APP_DIR, 'ios/Local.xcconfig'))) {
    throw new Error(
      'An iPhone build needs your own Apple team. Copy ios/Local.xcconfig.example to ios/Local.xcconfig and fill it in.'
    );
  }
  const udid = flag('--device');
  const device = udid ? { udid, name: udid } : await pickIphone();
  const [, metroPort] = await Promise.all([
    startServer(),
    startMetro(),
    installPods(),
  ]);

  step(`Building for ${device.name}`);
  await run(
    'xcodebuild',
    [
      '-workspace',
      IOS.workspace,
      '-scheme',
      IOS.scheme,
      '-configuration',
      'Debug',
      '-destination',
      `id=${device.udid}`,
      '-derivedDataPath',
      IOS.derivedData,
      '-allowProvisioningUpdates',
      'build',
    ],
    { log: 'xcodebuild.log' }
  );
  const app = path.join(
    IOS.derivedData,
    'Build/Products/Debug-iphoneos/AttestExample.app'
  );
  const bundleId = execFileSync(
    'plutil',
    ['-extract', 'CFBundleIdentifier', 'raw', '-o', '-', `${app}/Info.plist`],
    { cwd: APP_DIR, encoding: 'utf8' }
  ).trim();

  step('Installing');
  await run(
    'xcrun',
    ['devicectl', 'device', 'install', 'app', '--device', device.udid, app],
    {
      log: 'install.log',
    }
  );
  // The Debug build looks for Metro at <ip.txt host>:8081. On another port,
  // point it there with the RCT_jsLocation user default (a launch argument).
  const launchArgs = [];
  if (metroPort !== 8081) {
    const host = readFileSync(path.join(APP_DIR, app, 'ip.txt'), 'utf8').trim();
    launchArgs.push('-RCT_jsLocation', `${host}:${metroPort}`);
  }

  step('Launching');
  await run(
    'xcrun',
    [
      'devicectl',
      'device',
      'process',
      'launch',
      '--terminate-existing',
      '--device',
      device.udid,
      // `--` stops devicectl from parsing the app's own `-Key value` arguments.
      '--',
      bundleId,
      ...launchArgs,
    ],
    { log: 'install.log' }
  );
  ready(
    device.name,
    'On first launch, allow Local Network access so the app can reach Metro and the server.'
  );
}

async function demoAndroid() {
  const sdk =
    process.env.ANDROID_HOME ?? path.join(homedir(), 'Library/Android/sdk');
  const env = { ...process.env, ANDROID_HOME: sdk };
  const adb = path.join(sdk, 'platform-tools/adb');

  const serial =
    (await androidDevices(adb))[0] ?? (await bootEmulator(sdk, adb));
  const [, metroPort] = await Promise.all([startServer(), startMetro()]);
  const adbs = (...args) =>
    run(adb, ['-s', serial, ...args], { capture: true });
  await adbs('reverse', `tcp:${metroPort}`, `tcp:${metroPort}`);
  await adbs('reverse', `tcp:${SERVER_PORT}`, `tcp:${SERVER_PORT}`);

  step(`Building and launching on ${serial}`);
  await run(
    'npx',
    [
      'react-native',
      'run-android',
      '--no-packager',
      '--active-arch-only',
      '--device',
      serial,
      '--port',
      String(metroPort),
    ],
    { log: 'android.log', env }
  );
  ready(serial);
}

// --- Devices ----------------------------------------------------------------

async function pickIphone() {
  const out = path.join(tmpdir(), `devicectl-${process.pid}.json`);
  await run('xcrun', ['devicectl', 'list', 'devices', '--json-output', out], {
    capture: true,
  });
  const devices = JSON.parse(readFileSync(out, 'utf8'))
    .result.devices.filter(
      (d) =>
        d.hardwareProperties?.platform === 'iOS' &&
        d.hardwareProperties?.reality === 'physical' &&
        d.connectionProperties?.pairingState === 'paired'
    )
    .map((d) => ({
      udid: d.hardwareProperties.udid,
      name: d.deviceProperties?.name ?? d.hardwareProperties.udid,
      connected: d.connectionProperties.tunnelState === 'connected',
    }))
    .sort((a, b) => Number(b.connected) - Number(a.connected));
  if (devices.length === 0) {
    throw new Error(
      'No paired iPhone found. Connect one (USB or same Wi-Fi) and trust this Mac.'
    );
  }
  return devices[0];
}

async function androidDevices(adb) {
  const out = await run(adb, ['devices'], { capture: true });
  return out
    .split('\n')
    .slice(1)
    .filter((l) => l.endsWith('\tdevice'))
    .map((l) => l.split('\t')[0]);
}

async function bootEmulator(sdk, adb) {
  const emulator = path.join(sdk, 'emulator/emulator');
  const avds = (await run(emulator, ['-list-avds'], { capture: true }))
    .split('\n')
    .filter(Boolean);
  const avd = process.env.ANDROID_AVD ?? avds[0];
  if (!avd) throw new Error('No Android device connected and no AVD to boot.');

  step(`Booting emulator ${avd}`);
  spawn(emulator, ['-avd', avd], { detached: true, stdio: 'ignore' }).unref();
  await run(adb, ['wait-for-device'], { capture: true });
  for (;;) {
    const booted = await run(adb, ['shell', 'getprop', 'sys.boot_completed'], {
      capture: true,
    }).catch(() => '');
    if (booted.trim() === '1') break;
    await sleep(2000);
  }
  return (await androidDevices(adb))[0];
}

// --- Server, Metro, Pods ----------------------------------------------------

async function startServer() {
  if (
    (await get(`http://localhost:${SERVER_PORT}/`))?.startsWith(
      'react-native-attest'
    )
  ) {
    step(
      `Verify server already running on :${SERVER_PORT} (verdicts print in its terminal)`
    );
    return;
  }
  step(`Starting verify server on :${SERVER_PORT}`);
  const child = spawn(process.execPath, ['src/server.ts'], {
    cwd: SERVER_DIR,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...exampleAppConfig(), ...process.env },
  });
  children.push(child);
  prefix(child, '\x1b[36m[server]\x1b[0m ');
  child.on('exit', (code) => code && stop(code));
  await waitFor(() => get(`http://localhost:${SERVER_PORT}/`), 'verify server');
}

/**
 * The server's settings, read from what this app is built with: the App ID
 * from ios/Local.xcconfig and the App Attest environment from the
 * entitlements. Environment variables you set yourself win. The server's
 * Android defaults already match this app.
 */
function exampleAppConfig() {
  const read = (file) => {
    try {
      return readFileSync(path.join(APP_DIR, file), 'utf8');
    } catch {
      return '';
    }
  };
  const setting = (name) =>
    new RegExp(`^\\s*${name}\\s*=\\s*(\\S+)`, 'm').exec(
      read('ios/Local.xcconfig')
    )?.[1];
  const team = setting('DEVELOPMENT_TEAM');
  const bundleId = setting('PRODUCT_BUNDLE_IDENTIFIER');
  const environment =
    /appattest-environment<\/key>\s*<string>(\w+)<\/string>/.exec(
      read('ios/AttestExample/AttestExample.entitlements')
    )?.[1];
  return {
    ...(team && bundleId && { IOS_APP_ID: `${team}.${bundleId}` }),
    ...(environment && { IOS_ENVIRONMENT: environment }),
  };
}

/** Reuses this app's Metro if it's running, else starts one on the first free port. Returns the port. */
async function startMetro() {
  let free;
  for (const port of METRO_PORTS) {
    const owner = await metroOwner(port);
    if (owner === APP_DIR) {
      step(`Metro for this app already running on :${port}`);
      return port;
    }
    if (owner === null) free ??= port;
    else step(`Port ${port} is in use by ${owner}, so not using it`);
  }
  if (free === undefined)
    throw new Error(`No free Metro port in ${METRO_PORTS.join(', ')}`);

  const log = path.join(LOG_DIR, 'metro.log');
  step(`Starting Metro on :${free} (log: ${log})`);
  const child = spawn(
    'npx',
    ['react-native', 'start', '--no-interactive', '--port', String(free)],
    { cwd: APP_DIR, stdio: ['ignore', 'pipe', 'pipe'] }
  );
  children.push(child);
  const file = createWriteStream(log);
  child.stdout.pipe(file);
  child.stderr.pipe(file);
  await waitFor(async () => (await metroOwner(free)) === APP_DIR, 'Metro');
  return free;
}

/** null if nothing listens; the project root of the Metro there; or a description of whatever else answered. */
async function metroOwner(port) {
  try {
    const res = await fetch(`http://localhost:${port}/status`, {
      signal: AbortSignal.timeout(1500),
    });
    const root = res.headers.get('x-react-native-project-root');
    if ((await res.text()) !== 'packager-status:running')
      return 'a non-Metro server';
    return root ? safeRealpath(root) : 'a Metro without a project root header';
  } catch {
    return null;
  }
}

function safeRealpath(p) {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
}

async function installPods() {
  const lock = path.join(APP_DIR, 'ios/Podfile.lock');
  const manifest = path.join(APP_DIR, 'ios/Pods/Manifest.lock');
  if (
    existsSync(manifest) &&
    readFileSync(manifest, 'utf8') === readFileSync(lock, 'utf8')
  )
    return;

  step('Installing pods');
  // CocoaPods fails on non-UTF-8 shells.
  const env = { ...process.env, LANG: 'en_US.UTF-8', LC_ALL: 'en_US.UTF-8' };
  await run('bundle', ['install'], { log: 'pods.log', env });
  await run('bundle', ['exec', 'pod', 'install', '--project-directory=ios'], {
    log: 'pods.log',
    env,
  });
}

// --- Helpers ----------------------------------------------------------------

/** Runs a command; `capture` returns stdout, `log` writes output to a file and shows its tail on failure. */
function run(cmd, args, { log, capture, env } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd: APP_DIR,
      env: env ?? process.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    children.push(child);
    let output = '';
    const file = log
      ? createWriteStream(path.join(LOG_DIR, log), { flags: 'a' })
      : undefined;
    for (const stream of [child.stdout, child.stderr]) {
      stream.on('data', (chunk) => {
        if (capture && stream === child.stdout) output += chunk;
        else if (!file) output += chunk;
        file?.write(chunk);
      });
    }
    child.on('error', reject);
    child.on('close', (code) => {
      children.splice(children.indexOf(child), 1);
      file?.end();
      if (code === 0) return resolve(output);
      const where = log ? path.join(LOG_DIR, log) : `${cmd} ${args.join(' ')}`;
      const tail = log ? readTail(path.join(LOG_DIR, log)) : output.trim();
      reject(
        new Error(
          `${path.basename(cmd)} failed (exit ${code}). Full log: ${where}\n${tail}`
        )
      );
    });
  });
}

function readTail(file, lines = 25) {
  try {
    const all = readFileSync(file, 'utf8').trimEnd().split('\n');
    const errors = all.filter((l) => /error:|\bfailed\b|FAILURE/i.test(l));
    return (errors.length ? errors.slice(-lines) : all.slice(-lines)).join(
      '\n'
    );
  } catch {
    return '';
  }
}

async function get(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(1500) });
    return await res.text();
  } catch {
    return undefined;
  }
}

async function waitFor(probe, what, timeoutMs = 120_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await probe()) return;
    await sleep(500);
  }
  throw new Error(`${what} did not start within ${timeoutMs / 1000}s`);
}

function prefix(child, label) {
  for (const stream of [child.stdout, child.stderr]) {
    let buffer = '';
    stream.on('data', (chunk) => {
      buffer += chunk;
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) console.log(label + line);
    });
  }
}

function ready(target, note) {
  console.log(
    `\n\x1b[32mApp is running on ${target}.\x1b[0m Tap "Verify with server".`
  );
  if (note) console.log(note);
  if (children.length)
    console.log('Verdicts appear below. Ctrl+C stops the server and Metro.\n');
  else process.exit(0);
}

function step(message) {
  console.log(`\x1b[1m›\x1b[0m ${message}`);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function stop(code) {
  for (const child of children) child.kill('SIGTERM');
  process.exit(code);
}
