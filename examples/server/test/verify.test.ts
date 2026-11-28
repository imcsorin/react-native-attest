// Runs the verifiers on real tokens: an iPhone attestation and an Android
// emulator attestation from the example app, and real Pixel and Sony chains
// from Google's reference verifier (fixtures/google). Assertions are made
// here with a fresh key, since they only need a signature.

import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  verifyAndroidAssertion,
  verifyAndroidAttestation,
} from '../src/android.ts';
import { verifyIosAssertion, verifyIosAttestation } from '../src/ios.ts';
import { ecPoint, exportKey, sha256, type Check } from '../src/parse.ts';

const FIXTURES = path.join(import.meta.dirname, 'fixtures');
const fixture = (name: string) =>
  JSON.parse(readFileSync(path.join(FIXTURES, name), 'utf8'));
const failed = (checks: Check[]) =>
  checks.filter((c) => !c.ok).map((c) => c.name);
const decode = (token: string) =>
  JSON.parse(Buffer.from(token, 'base64').toString('utf8'));

describe('iOS attestation (real iPhone)', () => {
  const f = fixture('ios-device.json');
  const config = { appId: f.appId, environment: f.environment };
  const now = new Date(f.now);

  it('passes every check', () => {
    const { checks } = verifyIosAttestation(
      decode(f.token),
      f.challenge,
      config,
      now
    );
    assert.deepEqual(failed(checks), []);
  });

  it('rejects another challenge, app or environment', () => {
    const verdict = (challenge: string, appId: string, environment: string) =>
      failed(
        verifyIosAttestation(
          decode(f.token),
          challenge,
          { appId, environment: environment as 'production' },
          now
        ).checks
      );
    assert.deepEqual(verdict('other', f.appId, f.environment), [
      'Certificate nonce matches the challenge',
    ]);
    assert.deepEqual(
      verdict(f.challenge, 'ABCDE12345.com.other', f.environment),
      ['App ID is ABCDE12345.com.other']
    );
    assert.deepEqual(verdict(f.challenge, f.appId, 'production'), [
      'Environment is production',
      'Build is from TestFlight or the App Store',
    ]);
  });
});

describe('iOS assertion', () => {
  const appId = 'ABCDE12345.com.example.app';
  const config = { appId, environment: 'development' as const };
  const { publicKey, privateKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });
  const key = { publicKey: exportKey(publicKey), counter: 1 };

  // authenticatorData = rpIdHash ‖ flags ‖ counter; the object is CBOR.
  const assertion = (clientData: string, counter: number) => {
    const authData = Buffer.alloc(37);
    sha256(appId).copy(authData);
    authData.writeUInt32BE(counter, 33);
    const nonce = sha256(Buffer.concat([authData, sha256(clientData)]));
    const signature = sign('sha256', nonce, privateKey);
    const bytes = (b: Buffer) =>
      Buffer.concat([Buffer.from([0x58, b.length]), b]);
    const text = (s: string) =>
      Buffer.from([0x60 + s.length, ...Buffer.from(s)]);
    return Buffer.concat([
      Buffer.from([0xa2]),
      text('signature'),
      bytes(signature),
      text('authenticatorData'),
      bytes(authData),
    ]).toString('base64');
  };

  it('passes when the counter goes up', () => {
    const result = verifyIosAssertion(
      { assertion: assertion('{"challenge":"a"}', 2) },
      '{"challenge":"a"}',
      key,
      config
    );
    assert.deepEqual(failed(result.checks), []);
    assert.equal(result.counter, 2);
  });

  it('rejects changed client data and a replayed counter', () => {
    const token = { assertion: assertion('{"challenge":"a"}', 1) };
    assert.deepEqual(
      failed(
        verifyIosAssertion(token, '{"challenge":"b"}', key, config).checks
      ),
      ['Signature is valid for this client data', 'Counter is above 1']
    );
  });
});

describe('Android attestation (real emulator)', () => {
  it('fails the hardware checks, as emulators have no secure hardware', () => {
    const f = fixture('android-emulator.json');
    const { checks } = verifyAndroidAttestation(
      decode(f.token),
      f.challenge,
      {
        packageName: f.packageName,
        signatureDigests: [f.signatureDigest],
        revokedSerials: new Set(),
      },
      new Date(f.now)
    );
    assert.deepEqual(failed(checks), [
      'Root is a Google hardware attestation root',
      'Key is in secure hardware',
      'Key was generated in secure hardware',
      'Bootloader is locked',
      'Verified boot state is Verified',
    ]);
  });
});

describe("Android attestation (Google's test chains)", () => {
  // Google's chains weren't made from a challenge of ours, so that check
  // always fails. Everything else is real.
  const CHALLENGE = 'Attestation challenge matches the challenge';
  const UNLOCKED = [
    CHALLENGE,
    'Bootloader is locked',
    'Verified boot state is Verified',
  ];
  const cases = {
    'caiman/sdk36/TEE_EC_RKP': [CHALLENGE], // Pixel 9 Pro, TEE, RKP
    'caiman/sdk36/SB_EC_RKP': [CHALLENGE], // Pixel 9 Pro, StrongBox, RKP
    'tegu/sdk36/TEE_EC_2026_ROOT': [CHALLENGE], // Pixel 9a, 2026 EC root
    'tegu/sdk36/SB_EC_2026_ROOT': [CHALLENGE],
    'frankel/sdk37/TEE_EC_2026': [CHALLENGE], // Android 17
    // Factory provisioned; its CA signs the leaf while marked CA:FALSE.
    'sony-xperia10-iii/sdk33/TEE_EC': [CHALLENGE],
    'akita/sdk34/TEE_EC_NONE': UNLOCKED, // Unlocked Pixel 8a
    'blueline/sdk28/TEE_EC_NONE': UNLOCKED, // Unlocked Pixel 3
    'walleye/sdk27/TEE_EC_NONE': UNLOCKED, // Unlocked Pixel 2
    'marlin/sdk29/TEE_EC_NONE': [
      // Software attestation
      'Root is a Google hardware attestation root',
      CHALLENGE,
      'Key is in secure hardware',
      'Bootloader is locked',
      'Verified boot state is Verified',
    ],
  };

  for (const [name, expected] of Object.entries(cases)) {
    it(`${name} fails only ${expected.length === 1 ? 'the challenge' : 'the expected checks'}`, () => {
      const file = (ext: string) =>
        readFileSync(path.join(FIXTURES, 'google', `${name}.${ext}`), 'utf8');
      const certs = (
        file('pem').match(/-----BEGIN[\s\S]+?-----END CERTIFICATE-----/g) ?? []
      ).map((pem) => new X509Certificate(pem));
      // Google's decoding of the chain. Some files start with // comments.
      const decoded = JSON.parse(file('json').replace(/^\s*\/\/.*$/gm, ''));
      const enforced = decoded.softwareEnforced.attestationApplicationId
        ? decoded.softwareEnforced
        : decoded.hardwareEnforced;
      const app = enforced.attestationApplicationId;
      const { checks } = verifyAndroidAttestation(
        {
          keyId: sha256(ecPoint(certs[0]!.publicKey)).toString('base64'),
          certificateChain: certs.map((c) => c.raw.toString('base64')),
        },
        'not the challenge these chains were made with',
        {
          packageName: app.packages[0].name,
          signatureDigests: app.signatures.map((s: string) =>
            Buffer.from(s, 'base64').toString('hex')
          ),
          revokedSerials: new Set(),
        },
        // When the key was made, so short-lived certificates are in date.
        new Date(Number(enforced.creationDateTime))
      );
      assert.deepEqual(failed(checks), expected);
    });
  }

  it('fails when a certificate is revoked', () => {
    const pem = readFileSync(
      path.join(FIXTURES, 'google/caiman/sdk36/TEE_EC_RKP.pem'),
      'utf8'
    );
    const [leaf] = (
      pem.match(/-----BEGIN[\s\S]+?-----END CERTIFICATE-----/g) ?? []
    ).map((p) => new X509Certificate(p));
    const serial = leaf!.serialNumber.toLowerCase().replace(/^0+(?=.)/, '');
    const { checks } = verifyAndroidAttestation(
      {
        keyId: sha256(ecPoint(leaf!.publicKey)).toString('base64'),
        certificateChain: [
          leaf!.raw.toString('base64'),
          leaf!.raw.toString('base64'),
        ],
      },
      'x',
      {
        packageName: 'x',
        signatureDigests: [],
        revokedSerials: new Set([serial]),
      }
    );
    assert.ok(failed(checks).includes('No certificate is revoked'));
  });
});

describe('Android assertion', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });
  const key = { publicKey: exportKey(publicKey) };
  const clientData = '{"action":"buy","challenge":"a"}';
  const signature = sign(
    'sha256',
    Buffer.from(clientData),
    privateKey
  ).toString('base64');

  it('passes for the signed client data only', () => {
    assert.deepEqual(
      failed(verifyAndroidAssertion({ signature }, clientData, key).checks),
      []
    );
    assert.deepEqual(
      failed(
        verifyAndroidAssertion({ signature }, '{"action":"refund"}', key).checks
      ),
      ['Signature is valid for this client data']
    );
  });
});
