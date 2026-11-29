// A minimal OHTTP client (RFC 9458 + known-length BHTTP, RFC 9292). Used by the
// tests and by local end-to-end checks.
import { CipherSuite, DhkemX25519HkdfSha256, HkdfSha256, Aes128Gcm } from '@hpke/core'
import { writeVarint, readVarint } from '../shared/bhttp.js'

const suite = new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() })
const enc = new TextEncoder(), dec = new TextDecoder()
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...new Uint8Array(p)]))
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('')

// A fresh gateway key: { skHex, configHex, keyId, publicKey } for OHTTP_SK_HEX / OHTTP_CONFIG_HEX.
export async function gatewayKey(keyId = 128) {
  const keys = await suite.kem.generateKeyPair()
  const pk = new Uint8Array(await suite.kem.serializePublicKey(keys.publicKey))
  const sk = new Uint8Array(await suite.kem.serializePrivateKey(keys.privateKey))
  const config = concat([keyId, 0x00, 0x20], pk, [0x00, 0x04, 0x00, 0x01, 0x00, 0x01])
  return { skHex: hex(sk), configHex: hex(config), keyId, publicKey: keys.publicKey }
}

const slice = (out, bytes) => { writeVarint(out, bytes.length); for (const b of bytes) out.push(b) }
export function bhttpRequest({ method, authority, path, headers = [], body = new Uint8Array(0) }) {
  const out = [0]
  for (const s of [method, 'https', authority, path]) slice(out, enc.encode(s))
  const fields = []
  for (const [n, v] of headers) { slice(fields, enc.encode(n.toLowerCase())); slice(fields, enc.encode(v)) }
  slice(out, fields)
  slice(out, body)
  return Uint8Array.from(out)
}

export function bhttpResponse(buf) {
  let p = 0, framing, status, len
  ;[framing, p] = readVarint(buf, p)
  if (framing !== 1) throw new Error('framing')
  ;[status, p] = readVarint(buf, p)
  ;[len, p] = readVarint(buf, p)
  const end = p + len, headers = {}
  while (p < end) {
    let n, v
    ;[len, p] = readVarint(buf, p); n = dec.decode(buf.subarray(p, p + len)); p += len
    ;[len, p] = readVarint(buf, p); v = dec.decode(buf.subarray(p, p + len)); p += len
    headers[n] = v
  }
  ;[len, p] = readVarint(buf, p)
  return { status, headers, body: buf.subarray(p, p + len) }
}

// Seal a BHTTP request to `key`; returns { body, open(wire) → BHTTP response }.
export async function seal(key, bhttp) {
  const header = Uint8Array.of(key.keyId, 0, 0x20, 0, 1, 0, 1)
  const sender = await suite.createSenderContext({ recipientPublicKey: key.publicKey, info: concat(enc.encode('message/bhttp request'), [0], header) })
  const body = concat(header, sender.enc, await sender.seal(bhttp))
  async function open(wire) {
    wire = new Uint8Array(wire)
    const secret = await sender.export(enc.encode('message/bhttp response'), 16)
    const ikm = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits'])
    const salt = concat(sender.enc, wire.slice(0, 16))
    const derive = (label, n) => crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(label) }, ikm, n * 8)
    const aes = await crypto.subtle.importKey('raw', await derive('key', 16), 'AES-GCM', false, ['decrypt'])
    return bhttpResponse(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: await derive('nonce', 12) }, aes, wire.slice(16))))
  }
  return { body, open }
}

// Seal to a published key config (hex of the /ohttp-configs bytes), as a client does.
export async function sealToConfig(configHex, bhttp) {
  const c = Uint8Array.from(configHex.match(/../g).map((h) => parseInt(h, 16)))
  const publicKey = await suite.kem.deserializePublicKey(c.slice(3, 35).buffer)
  return seal({ keyId: c[0], publicKey }, bhttp)
}
