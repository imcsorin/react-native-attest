/* eslint-disable no-bitwise -- byte-level parsing */
// Tiny readers for the two binary formats inside the tokens, so the example
// needs no dependencies. In your own server, any CBOR or ASN.1 DER library
// does the same job.
//
// - CBOR (RFC 8949): Apple's attestation and assertion objects.
// - DER (ITU-T X.690): X.509 certificate extensions, which hold Apple's nonce
//   and Android's key description.

import {
  createHash,
  createPublicKey,
  type KeyObject,
  type X509Certificate,
} from 'node:crypto';

/** One named check in a verdict. The example app lists them. */
export type Check = { name: string; ok: boolean };

export function sha256(data: Buffer | string): Buffer {
  return createHash('sha256').update(data).digest();
}

/**
 * The key's X9.62 uncompressed point, 0x04 ‖ X ‖ Y. Apple defines the key ID
 * as its SHA-256; the library's Android side uses the same definition.
 */
export function ecPoint(key: KeyObject): Buffer {
  const { x, y } = key.export({ format: 'jwk' });
  if (!x || !y) throw new Error('Expected an EC key');
  return Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(x, 'base64url'),
    Buffer.from(y, 'base64url'),
  ]);
}

/** A public key as base64 DER (SubjectPublicKeyInfo), to store until assertions arrive. */
export function exportKey(key: KeyObject): string {
  return key.export({ type: 'spki', format: 'der' }).toString('base64');
}

export function importKey(stored: string): KeyObject {
  return createPublicKey({
    key: Buffer.from(stored, 'base64'),
    format: 'der',
    type: 'spki',
  });
}

// --- CBOR --------------------------------------------------------------------

export type Cbor =
  number | string | boolean | null | Buffer | Cbor[] | Map<Cbor, Cbor>;

/** Reads one CBOR value at `at`. Returns it and where the next value starts. */
export function readCbor(buf: Buffer, at = 0): { value: Cbor; end: number } {
  const first = byte(buf, at++);
  const major = first >> 5;
  let n = first & 0x1f;
  if (n >= 24) {
    if (n > 27) throw new Error('Unsupported CBOR length');
    const size = 1 << (n - 24);
    n = 0;
    for (let i = 0; i < size; i++) n = n * 256 + byte(buf, at++);
  }
  switch (major) {
    case 0:
      return { value: n, end: at };
    case 1:
      return { value: -1 - n, end: at };
    case 2:
    case 3: {
      if (at + n > buf.length) throw new Error('CBOR runs past the end');
      const bytes = buf.subarray(at, at + n);
      return {
        value: major === 2 ? bytes : bytes.toString('utf8'),
        end: at + n,
      };
    }
    case 4: {
      const items: Cbor[] = [];
      for (let i = 0; i < n; i++) {
        const item = readCbor(buf, at);
        items.push(item.value);
        at = item.end;
      }
      return { value: items, end: at };
    }
    case 5: {
      const map = new Map<Cbor, Cbor>();
      for (let i = 0; i < n; i++) {
        const key = readCbor(buf, at);
        const value = readCbor(buf, key.end);
        map.set(key.value, value.value);
        at = value.end;
      }
      return { value: map, end: at };
    }
    case 7:
      if (n === 20 || n === 21) return { value: n === 21, end: at };
      if (n === 22) return { value: null, end: at };
  }
  throw new Error(`Unsupported CBOR type ${major}`);
}

export function cborMap(value: Cbor | undefined): Map<Cbor, Cbor> {
  if (!(value instanceof Map)) throw new Error('Expected a CBOR map');
  return value;
}

export function cborBytes(value: Cbor | undefined): Buffer {
  if (!Buffer.isBuffer(value)) throw new Error('Expected CBOR bytes');
  return value;
}

// --- DER ---------------------------------------------------------------------

/** `cls` is 0 for universal types (SEQUENCE, INTEGER...), 2 for [n] tags. */
export type Der = { cls: number; tag: number; value: Buffer };

export function readDer(buf: Buffer, at = 0): Der & { end: number } {
  const first = byte(buf, at++);
  let tag = first & 0x1f;
  if (tag === 0x1f) {
    // Tags above 30, such as Android's [704] rootOfTrust, take more bytes.
    tag = 0;
    let b: number;
    do {
      b = byte(buf, at++);
      tag = tag * 128 + (b & 0x7f);
    } while (b & 0x80);
  }
  let length = byte(buf, at++);
  if (length & 0x80) {
    const size = length & 0x7f;
    if (size === 0 || size > 4) throw new Error('Unsupported DER length');
    length = 0;
    for (let i = 0; i < size; i++) length = length * 256 + byte(buf, at++);
  }
  if (at + length > buf.length) throw new Error('DER runs past the end');
  return {
    cls: first >> 6,
    tag,
    value: buf.subarray(at, at + length),
    end: at + length,
  };
}

/** The elements inside a SEQUENCE, SET or [n] tag. */
export function derChildren(node: Der | undefined): Der[] {
  if (!node) throw new Error('Missing DER element');
  const out: Der[] = [];
  for (let at = 0; at < node.value.length;) {
    const child = readDer(node.value, at);
    out.push(child);
    at = child.end;
  }
  return out;
}

/** A non-negative INTEGER or ENUMERATED. */
export function derInt(node: Der | undefined): number {
  if (!node) throw new Error('Missing DER integer');
  let n = 0;
  for (const b of node.value) n = n * 256 + b;
  return n;
}

/** The value of the certificate extension with this OID, or undefined. */
export function extension(
  cert: X509Certificate,
  oid: string
): Buffer | undefined {
  // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { ..., [3] extensions } }
  const tbs = derChildren(readDer(cert.raw))[0];
  const wrapper = derChildren(tbs).find((n) => n.cls === 2 && n.tag === 3);
  if (!wrapper) return undefined;
  // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }
  for (const ext of derChildren(derChildren(wrapper)[0])) {
    const fields = derChildren(ext);
    if (fields[0] && oidString(fields[0].value) === oid) {
      return fields[fields.length - 1]?.value;
    }
  }
  return undefined;
}

function oidString(bytes: Buffer): string {
  const first = byte(bytes, 0);
  const parts = [Math.floor(first / 40), first % 40];
  let n = 0;
  for (const b of bytes.subarray(1)) {
    n = n * 128 + (b & 0x7f);
    if (!(b & 0x80)) {
      parts.push(n);
      n = 0;
    }
  }
  return parts.join('.');
}

function byte(buf: Buffer, at: number): number {
  const b = buf[at];
  if (b === undefined) throw new Error('Unexpected end of data');
  return b;
}
