// Verifies iOS App Attest tokens. The step numbers are the ones in Apple's
// "Validating apps that connect to your server":
// https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
//
// Apple's objects reuse WebAuthn's authenticator data layout
// (https://www.w3.org/TR/webauthn/#sec-authenticator-data):
//
//   bytes 0–31   rpIdHash         SHA-256 of your App ID
//   byte  32     flags            0x80: extensions follow
//   bytes 33–36  counter          assertions signed so far
//   bytes 37–52  aaguid           development or production
//   bytes 53–54  credentialId length, then the credentialId (the key ID),
//                then the public key (COSE), then the extensions (CBOR)
//
// Assertions carry only the first three fields, then the extensions.

import { verify, X509Certificate } from 'node:crypto';
import {
  cborBytes,
  cborMap,
  derChildren,
  ecPoint,
  exportKey,
  extension,
  importKey,
  readCbor,
  readDer,
  sha256,
  type Check,
} from './parse.ts';

export type IosConfig = {
  /** `<Team ID>.<bundle ID>`, e.g. `ABCDE12345.com.example.app`. */
  appId: string;
  /**
   * Your app's `com.apple.developer.devicecheck.appattest-environment`
   * entitlement. TestFlight and App Store builds always use production.
   */
  environment: 'development' | 'production';
};

// Step 8: the aaguid names the environment that made the key. Apple's
// validation steps say `appattestdevelop`, and "Preparing to use the App
// Attest service" says `appattestsandbox`, so development accepts both.
const AAGUIDS = {
  development: ['appattestdevelop', 'appattestsandbox'],
  production: ['appattest\0\0\0\0\0\0\0'],
};

// Steps 10 and 7 (assertion): how the build was signed, one of Apple's
// validation categories. Production accepts TestFlight (2) and App Store (4);
// development also accepts development-signed (3) and Enterprise or ad hoc (5).
// https://developer.apple.com/documentation/lightweightcoderequirements/validationcategory
const CATEGORIES = { development: [2, 3, 4, 5], production: [2, 4] };

/**
 * Checks an attestation token, which the app sends once per install. On
 * success, store `publicKey` with the key ID and a counter of 0.
 */
export function verifyIosAttestation(
  token: { keyId: string; attestation: string },
  challenge: string,
  config: IosConfig,
  now = new Date()
): { checks: Check[]; publicKey: string } {
  const checks: Check[] = [];
  const check = (name: string, ok: boolean) => checks.push({ name, ok });

  // The attestation object is CBOR: { fmt, attStmt: { x5c, receipt }, authData }.
  const object = cborMap(
    readCbor(Buffer.from(token.attestation, 'base64')).value
  );
  const statement = cborMap(object.get('attStmt'));
  const authData = cborBytes(object.get('authData'));
  const x5c = statement.get('x5c');
  if (!Array.isArray(x5c) || x5c.length !== 2) {
    throw new Error('Expected two certificates in x5c');
  }
  const [credCert, intermediate] = x5c.map(
    (der) => new X509Certificate(cborBytes(der))
  ) as [X509Certificate, X509Certificate];
  const keyId = Buffer.from(token.keyId, 'base64');
  check('Format is apple-appattest', object.get('fmt') === 'apple-appattest');

  // Step 1: credCert ← intermediate ← Apple's App Attestation root.
  check(
    'Certificates lead to the Apple App Attestation Root CA',
    issuedBy(credCert, intermediate, now) &&
      issuedBy(intermediate, APPLE_ROOT, now)
  );

  // Steps 2–4: nonce = SHA-256(authData ‖ SHA-256(challenge)), in credCert's
  // extension 1.2.840.113635.100.8.2, as SEQUENCE { [1] { OCTET STRING } }.
  // The library hashes the challenge's UTF-8 bytes, so the server does too.
  const nonce = sha256(Buffer.concat([authData, sha256(challenge)]));
  const ext = extension(credCert, '1.2.840.113635.100.8.2');
  const found = ext && derChildren(derChildren(readDer(ext))[0])[0]?.value;
  check('Certificate nonce matches the challenge', !!found?.equals(nonce));
  // Apple's macOS-only aclBlob check doesn't apply: the library doesn't
  // attest on a Mac.

  // Step 5.
  check(
    'Key ID is the hash of the certificate public key',
    sha256(ecPoint(credCert.publicKey)).equals(keyId)
  );
  // Step 6.
  check(`App ID is ${config.appId}`, rpIdMatches(authData, config));
  // Step 7.
  check('Counter is 0', authData.readUInt32BE(33) === 0);
  // Step 8.
  const aaguid = authData.subarray(37, 53);
  check(
    `Environment is ${config.environment}`,
    AAGUIDS[config.environment].some((a) => Buffer.from(a).equals(aaguid))
  );
  // Step 9.
  const idLength = authData.readUInt16BE(53);
  check(
    'Credential ID is the key ID',
    authData.subarray(55, 55 + idLength).equals(keyId)
  );
  // Steps 10–11: the extensions come after the COSE public key.
  const keyEnd = readCbor(authData, 55 + idLength).end;
  checkExtensions(check, authData, keyEnd, config);

  // Apple also asks you to verify and store attStmt's `receipt`. It's only
  // used to fetch Apple's fraud risk metric (how many keys this device has
  // attested), which the example doesn't do. See the README.
  return { checks, publicKey: exportKey(credCert.publicKey) };
}

/**
 * Checks a token from `getToken(body)`, using the key stored at attestation.
 * `clientData` is the token's challenge, a newline, then the request body. On
 * success, store the returned `counter`.
 */
export function verifyIosAssertion(
  token: { assertion: string },
  clientData: string,
  key: { publicKey: string; counter: number },
  config: IosConfig
): { checks: Check[]; counter: number } {
  const checks: Check[] = [];
  const check = (name: string, ok: boolean) => checks.push({ name, ok });

  // The assertion object is CBOR: { signature, authenticatorData }.
  const object = cborMap(
    readCbor(Buffer.from(token.assertion, 'base64')).value
  );
  const signature = cborBytes(object.get('signature'));
  const authData = cborBytes(object.get('authenticatorData'));

  // Steps 1–3: the signature covers SHA-256(authData ‖ SHA-256(clientData)).
  const nonce = sha256(Buffer.concat([authData, sha256(clientData)]));
  check(
    'Signature is valid for this client data',
    verify('sha256', nonce, importKey(key.publicKey), signature)
  );
  // Step 4.
  check(`App ID is ${config.appId}`, rpIdMatches(authData, config));
  // Step 5: the counter only goes up, so an old assertion can't be replayed.
  const counter = authData.readUInt32BE(33);
  check(`Counter is above ${key.counter}`, counter > key.counter);
  // Step 6 (the client data holds a challenge you issued) is in server.ts.
  // Steps 7–8: the extensions come right after the counter (iOS 27 and later).
  checkExtensions(check, authData, 37, config);

  return { checks, counter };
}

function rpIdMatches(authData: Buffer, config: IosConfig): boolean {
  return authData.subarray(0, 32).equals(sha256(config.appId));
}

function checkExtensions(
  check: (name: string, ok: boolean) => void,
  authData: Buffer,
  at: number,
  config: IosConfig
): void {
  // Older iOS versions send no extensions. That's fine: the authenticator data
  // is signed, so nobody can strip them.
  // eslint-disable-next-line no-bitwise -- flags byte
  if (((authData[32] ?? 0) & 0x80) === 0 || at >= authData.length) return;
  const extensions = cborMap(readCbor(authData, at).value);

  // A UInt32. Some iOS versions encode it as 4 little-endian bytes.
  const raw = extensions.get('apple_validation_category_01');
  const category =
    Buffer.isBuffer(raw) && raw.length === 4 ? raw.readUInt32LE(0) : raw;
  if (category !== undefined) {
    check(
      config.environment === 'production'
        ? 'Build is from TestFlight or the App Store'
        : 'Build is from TestFlight, the App Store, Xcode or ad hoc',
      typeof category === 'number' &&
        CATEGORIES[config.environment].includes(category)
    );
  }
  // `apple_bundle_version_01` is the build's CFBundleVersion. To turn away
  // old builds, compare it with your minimum here.
}

/** `cert` is signed by `issuer` and within its dates. */
function issuedBy(
  cert: X509Certificate,
  issuer: X509Certificate,
  now: Date
): boolean {
  return (
    cert.checkIssued(issuer) &&
    cert.verify(issuer.publicKey) &&
    new Date(cert.validFrom) <= now &&
    now <= new Date(cert.validTo)
  );
}

// https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
const APPLE_ROOT = new X509Certificate(`-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----`);
