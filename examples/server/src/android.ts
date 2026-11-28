// Verifies Android Key Attestation tokens. The step numbers are the ones in
// Google's "Verify hardware-backed key pairs with key attestation":
// https://developer.android.com/privacy-and-security/security-key-attestation
// The key description's fields are defined in AOSP's schema:
// https://source.android.com/docs/security/features/keystore/attestation#schema
//
// On a JVM server, use Google's verifier instead, which Google recommends:
// https://github.com/android/keyattestation

import { verify, X509Certificate } from 'node:crypto';
import {
  derChildren,
  derInt,
  ecPoint,
  exportKey,
  extension,
  importKey,
  readDer,
  sha256,
  type Check,
  type Der,
} from './parse.ts';

export type AndroidConfig = {
  /** Your `applicationId`, e.g. `com.example.app`. */
  packageName: string;
  /**
   * SHA-256 of your app signing certificates, in hex (colons are fine). With
   * Play App Signing, use the app signing key from Play Console, not your
   * upload key.
   */
  signatureDigests: string[];
  /**
   * Serial numbers on Google's revocation list. `undefined` when the list
   * couldn't be fetched: the revocation check then fails.
   */
  revokedSerials: ReadonlySet<string> | undefined;
};

const KEY_DESCRIPTION_OID = '1.3.6.1.4.1.11129.2.1.17';
// AuthorizationList tags from the schema.
const TAG_ORIGIN = 702;
const TAG_ROOT_OF_TRUST = 704;
const TAG_APPLICATION_ID = 709;

/**
 * Checks an attestation token, which the app sends once per install. On
 * success, store `publicKey` with the key ID.
 */
export function verifyAndroidAttestation(
  token: { keyId: string; certificateChain: string[] },
  challenge: string,
  config: AndroidConfig,
  now = new Date()
): { checks: Check[]; publicKey: string } {
  const checks: Check[] = [];
  const check = (name: string, ok: boolean) => checks.push({ name, ok });

  // Step 1 happened on the phone: the chain, leaf first.
  const certs = token.certificateChain.map(
    (der) => new X509Certificate(Buffer.from(der, 'base64'))
  );
  const leaf = certs[0];
  const root = certs[certs.length - 1];
  if (!leaf || !root || certs.length < 2) {
    throw new Error('Expected a certificate chain');
  }
  const publicKey = exportKey(leaf.publicKey);

  // Step 3: each certificate is signed by the next. Like Google's verifier,
  // this checks names and signatures only: some factory chains (e.g. the Sony
  // Xperia 10 III's) sign the leaf with a certificate not marked as a CA.
  check(
    'Each certificate is signed by the next',
    certs.slice(0, -1).every((cert, i) => {
      const issuer = certs[i + 1] as X509Certificate;
      return cert.issuer === issuer.subject && cert.verify(issuer.publicKey);
    })
  );
  // The root is compared by its key: Google has reissued its RSA root with the
  // same key, so phones send different copies of it.
  check(
    'Root is a Google hardware attestation root',
    root.verify(root.publicKey) &&
      GOOGLE_ROOTS.some((r) => r.publicKey.equals(root.publicKey))
  );
  // Dates. Skip the leaf (the phone sets them) and the root (trusted by its
  // key). Google says factory keys stay trusted after their certificates
  // expire, but Remote Key Provisioning (RKP) certificates are short-lived on
  // purpose, so their dates count. In factory chains, the certificate under
  // the root has a serial number in its subject.
  const factory =
    certs.length > 2 &&
    /^serialNumber=/m.test(
      (certs[certs.length - 2] as X509Certificate).subject
    );
  check(
    'Certificates are within their dates',
    certs
      .slice(1, -1)
      .every(
        (c) =>
          new Date(c.validFrom) <= now &&
          (factory || now <= new Date(c.validTo))
      )
  );

  // Step 4: Google revokes leaked attestation keys.
  const revoked = config.revokedSerials;
  check(
    'No certificate is revoked',
    revoked !== undefined && !certs.some((c) => revoked.has(serial(c)))
  );

  // Step 5 (provisioning info, optional) is skipped.

  // Step 6: only the extension nearest the root can be trusted. The library
  // never signs its keys with another attested key (setAttestKeyAlias), so
  // that's always the leaf. One anywhere else means someone added a fake
  // certificate below a real attested key.
  check(
    'Only the leaf has the attestation extension',
    certs.slice(1).every((c) => extension(c, KEY_DESCRIPTION_OID) === undefined)
  );
  check(
    'Key ID is the hash of the certificate public key',
    sha256(ecPoint(leaf.publicKey)).equals(Buffer.from(token.keyId, 'base64'))
  );
  const ext = extension(leaf, KEY_DESCRIPTION_OID);
  if (!ext) {
    check('Leaf has the attestation extension', false);
    return { checks, publicKey };
  }

  // Step 7: compare the key description with what the library asked for.
  // KeyDescription ::= SEQUENCE { attestationVersion, attestationSecurityLevel,
  //   keyMintVersion, keyMintSecurityLevel, attestationChallenge, uniqueId,
  //   softwareEnforced, hardwareEnforced }
  const [, level, , keyMintLevel, attestationChallenge, , software, hardware] =
    derChildren(readDer(ext));
  const softwareList = authorizations(software);
  const hardwareList = authorizations(hardware);

  // The library passes SHA-256(challenge) to setAttestationChallenge(), the
  // same hash iOS uses.
  check(
    'Attestation challenge matches the challenge',
    !!attestationChallenge?.value.equals(sha256(challenge))
  );
  // SecurityLevel: 0 Software, 1 TrustedEnvironment (TEE), 2 StrongBox.
  check(
    'Key is in secure hardware',
    derInt(level) >= 1 && derInt(keyMintLevel) === derInt(level)
  );

  // Read these from hardwareEnforced only: the secure hardware sets them, so
  // a compromised Android can't change them.
  const origin = hardwareList.get(TAG_ORIGIN);
  check(
    'Key was generated in secure hardware',
    origin !== undefined && derInt(origin) === 0 // 0 = GENERATED, not imported
  );
  // RootOfTrust ::= SEQUENCE { verifiedBootKey, deviceLocked BOOLEAN,
  //   verifiedBootState ENUMERATED, ... }. Verified = 0.
  const rootOfTrust = hardwareList.get(TAG_ROOT_OF_TRUST);
  const [, deviceLocked, bootState] = rootOfTrust
    ? derChildren(rootOfTrust)
    : [];
  check('Bootloader is locked', (deviceLocked?.value[0] ?? 0) !== 0);
  check(
    'Verified boot state is Verified',
    bootState !== undefined && derInt(bootState) === 0
  );

  // attestationApplicationId is an OCTET STRING holding SEQUENCE {
  //   packageInfos SET OF SEQUENCE { packageName, version },
  //   signatureDigests SET OF OCTET STRING }.
  // Android fills it in, so it's in softwareEnforced. That's trustworthy once
  // the two boot checks above pass. Some phones on Android 15 and earlier
  // report "UnknownPackage"; that fails here, because nothing then ties the
  // key to your app.
  const appId =
    softwareList.get(TAG_APPLICATION_ID) ??
    hardwareList.get(TAG_APPLICATION_ID);
  const [packages, digests] = appId ? derChildren(readDer(appId.value)) : [];
  const names = packages
    ? derChildren(packages).map((p) =>
        derChildren(p)[0]?.value.toString('utf8')
      )
    : [];
  check(`Package is ${config.packageName}`, names.includes(config.packageName));
  const allowed = config.signatureDigests.map((d) =>
    d.replace(/:/g, '').toLowerCase()
  );
  check(
    'Signed with your signing certificate',
    !!digests &&
      derChildren(digests).some((d) =>
        allowed.includes(d.value.toString('hex'))
      )
  );

  // Google also recommends checking that hardwareEnforced's osPatchLevel
  // (tag 706) is recent, because leaked factory keys mostly come from old,
  // unpatched phones. See the README.
  return { checks, publicKey };
}

/**
 * Checks a token from `getToken(body)`, using the key stored at attestation.
 * `clientData` is the token's challenge, a newline, then the request body. The
 * library signs its UTF-8 bytes with the attested key (ECDSA P-256 with
 * SHA-256). Android has no counter: the single-use challenge is what stops
 * replays.
 */
export function verifyAndroidAssertion(
  token: { signature: string },
  clientData: string,
  key: { publicKey: string }
): { checks: Check[] } {
  const ok = verify(
    'sha256',
    Buffer.from(clientData, 'utf8'),
    importKey(key.publicKey),
    Buffer.from(token.signature, 'base64')
  );
  return { checks: [{ name: 'Signature is valid for this client data', ok }] };
}

/**
 * Fetches Google's list of revoked attestation certificates. Google asks you
 * to fetch it again when its Cache-Control max-age runs out.
 */
export async function fetchRevokedSerials(): Promise<{
  serials: Set<string>;
  maxAgeMs: number;
}> {
  const res = await fetch('https://android.googleapis.com/attestation/status', {
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = (await res.json()) as { entries: Record<string, unknown> };
  const maxAge = /max-age=(\d+)/.exec(res.headers.get('cache-control') ?? '');
  return {
    serials: new Set(Object.keys(body.entries).map(normalizeSerial)),
    maxAgeMs: maxAge ? Number(maxAge[1]) * 1000 : 60 * 60_000,
  };
}

/** The list's keys are serial numbers in lowercase hex, without leading zeros. */
function serial(cert: X509Certificate): string {
  return normalizeSerial(cert.serialNumber);
}

function normalizeSerial(hex: string): string {
  return hex.toLowerCase().replace(/^0+(?=.)/, '');
}

/** AuthorizationList entries are `[tag] EXPLICIT value`. Returns tag → value. */
function authorizations(list: Der | undefined): Map<number, Der> {
  const map = new Map<number, Der>();
  for (const entry of derChildren(list)) {
    const value = derChildren(entry)[0];
    if (entry.cls === 2 && value) map.set(entry.tag, value);
  }
  return map;
}

// Google's hardware attestation roots, from
// https://android.googleapis.com/attestation/root (fetched 2026-11-17).
// Google rotates them rarely; refresh this list from that URL when it does.
const GOOGLE_ROOTS = [
  // RSA root. Older copies with the same key (2016, 2019, 2021) also match.
  `-----BEGIN CERTIFICATE-----
MIIFHDCCAwSgAwIBAgIJAPHBcqaZ6vUdMA0GCSqGSIb3DQEBCwUAMBsxGTAXBgNV
BAUTEGY5MjAwOWU4NTNiNmIwNDUwHhcNMjIwMzIwMTgwNzQ4WhcNNDIwMzE1MTgw
NzQ4WjAbMRkwFwYDVQQFExBmOTIwMDllODUzYjZiMDQ1MIICIjANBgkqhkiG9w0B
AQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdS
Sxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7
tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggj
nar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGq
C4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQ
oVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+O
JtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/Eg
sTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRi
igHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+M
RPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9E
aDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5Um
AGMCAwEAAaNjMGEwHQYDVR0OBBYEFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMB8GA1Ud
IwQYMBaAFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMA8GA1UdEwEB/wQFMAMBAf8wDgYD
VR0PAQH/BAQDAgIEMA0GCSqGSIb3DQEBCwUAA4ICAQB8cMqTllHc8U+qCrOlg3H7
174lmaCsbo/bJ0C17JEgMLb4kvrqsXZs01U3mB/qABg/1t5Pd5AORHARs1hhqGIC
W/nKMav574f9rZN4PC2ZlufGXb7sIdJpGiO9ctRhiLuYuly10JccUZGEHpHSYM2G
tkgYbZba6lsCPYAAP83cyDV+1aOkTf1RCp/lM0PKvmxYN10RYsK631jrleGdcdkx
oSK//mSQbgcWnmAEZrzHoF1/0gso1HZgIn0YLzVhLSA/iXCX4QT2h3J5z3znluKG
1nv8NQdxei2DIIhASWfu804CA96cQKTTlaae2fweqXjdN1/v2nqOhngNyz1361mF
mr4XmaKH/ItTwOe72NI9ZcwS1lVaCvsIkTDCEXdm9rCNPAY10iTunIHFXRh+7KPz
lHGewCq/8TOohBRn0/NNfh7uRslOSZ/xKbN9tMBtw37Z8d2vvnXq/YWdsm1+JLVw
n6yYD/yacNJBlwpddla8eaVMjsF6nBnIgQOf9zKSe06nSTqvgwUHosgOECZJZ1Eu
zbH4yswbt02tKtKEFhx+v+OTge/06V+jGsqTWLsfrOCNLuA8H++z+pUENmpqnnHo
vaI47gC+TNpkgYGkkBT6B/m/U01BuOBBTzhIlMEZq9qkDWuM2cA5kW5V3FJUcfHn
w1IdYIg2Wxg7yHcQZemFQg==
-----END CERTIFICATE-----`,
  // EC root, signing new chains since February 2026.
  `-----BEGIN CERTIFICATE-----
MIICIjCCAaigAwIBAgIRAISp0Cl7DrWK5/8OgN52BgUwCgYIKoZIzj0EAwMwUjEc
MBoGA1UEAwwTS2V5IEF0dGVzdGF0aW9uIENBMTEQMA4GA1UECwwHQW5kcm9pZDET
MBEGA1UECgwKR29vZ2xlIExMQzELMAkGA1UEBhMCVVMwHhcNMjUwNzE3MjIzMjE4
WhcNMzUwNzE1MjIzMjE4WjBSMRwwGgYDVQQDDBNLZXkgQXR0ZXN0YXRpb24gQ0Ex
MRAwDgYDVQQLDAdBbmRyb2lkMRMwEQYDVQQKDApHb29nbGUgTExDMQswCQYDVQQG
EwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABCPaI3FO3z5bBQo8cuiEas4HjqCt
G/mLFfRT0MsIssPBEEU5Cfbt6sH5yOAxqEi5QagpU1yX4HwnGb7OtBYpDTB57uH5
Eczm34A5FNijV3s0/f0UPl7zbJcTx6xwqMIRq6NCMEAwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIyuyz7RkOb3NaBqQ5lZuA0QepA
MAoGCCqGSM49BAMDA2gAMGUCMETfjPO/HwqReR2CS7p0ZWoD/LHs6hDi422opifH
EUaYLxwGlT9SLdjkVpz0UUOR5wIxAIoGyxGKRHVTpqpGRFiJtQEOOTp/+s1GcxeY
uR2zh/80lQyu9vAFCj6E4AXc+osmRg==
-----END CERTIFICATE-----`,
].map((pem) => new X509Certificate(pem));
