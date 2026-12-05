// Dual-key isolation & omega-e2ee-v1 end-to-end encrypted envelope engine.
// Strictly implements OMEGA Architecture Policy sections 3.1, 3.3, 4, 7 and 8:
// - Branch 1: secp256k1 (EVM BIP-44 m/44'/60'/0'/0/0) -> identity & tx signing ONLY.
// - Branch 2: X25519 derived via HKDF-SHA256 (domain="OMEGA-E2EE-v1") -> E2EE documents & messages ONLY.
// - Envelope: AES-256-GCM (unique 96-bit IV) + per-recipient ephemeral X25519 ECDH + HKDF-SHA256 key-wrap.
// - Zero plaintext filenames or PII outside the ciphertext.

import { scryptAsync } from '@noble/hashes/scrypt'
import { mnemonicToSeedSync } from '@scure/bip39'
import { bytesToHex, hexToBytes } from 'viem'

export const OMEGA_E2EE_VERSION = 'omega-e2ee-v1' as const
export const OMEGA_E2EE_DOMAIN = 'OMEGA-E2EE-v1'
export const OMEGA_WRAP_INFO = 'OMEGA-E2EE-v1-wrap'

// Standard RFC 8410 PKCS#8 prefix for a 32-byte raw X25519 private key
const X25519_PKCS8_PREFIX = hexToBytes('0x302e020100300506032b656e04220420')

const enc = new TextEncoder()
const dec = new TextDecoder()

export function toBase64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin)
}

export function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.length
  }
  return out
}

export type X25519KeyPairMaterial = {
  privateKeyRaw: Uint8Array // 32 bytes (NEVER equals secp256k1 signing key)
  publicKeyRaw: Uint8Array // 32 bytes
  publicKeyHex: `0x${string}` // bytes32 ready for ILoginNFT.encryptionPubKey
  publicKeyBase64: string
}

async function importX25519Private(raw32: Uint8Array): Promise<CryptoKey> {
  if (raw32.length !== 32) throw new Error('X25519 private key must be 32 bytes')
  const pkcs8 = concatBytes(X25519_PKCS8_PREFIX, raw32)
  return crypto.subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, true, ['deriveBits'])
}

async function importX25519Public(raw32: Uint8Array): Promise<CryptoKey> {
  if (raw32.length !== 32) throw new Error('X25519 public key must be 32 bytes')
  return crypto.subtle.importKey('raw', raw32, { name: 'X25519' }, true, [])
}

async function derivePublicFromPrivateX25519(raw32: Uint8Array): Promise<Uint8Array> {
  const priv = await importX25519Private(raw32)
  const jwk = await crypto.subtle.exportKey('jwk', priv)
  if (!jwk.x) throw new Error('Failed to derive X25519 public key from private key')
  // base64url -> Uint8Array
  const b64 = jwk.x.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (jwk.x.length % 4)) % 4)
  return fromBase64(b64)
}

/**
 * Derives an isolated X25519 encryption keypair from a master seed (mnemonic or WebAuthn PRF output)
 * using HKDF-SHA256 with domain separation ("OMEGA-E2EE-v1") and account index + rotation epoch.
 * Never reuses the secp256k1 transaction signing private key directly (Policy Rule #3).
 */
export async function deriveEncryptionKeyPair(
  rootMaterial: { mnemonic: string; addressIndex?: number } | { prfSeed: Uint8Array },
  keyEpoch = 0,
): Promise<X25519KeyPairMaterial> {
  let ikm: Uint8Array
  let contextLabel: string
  if ('mnemonic' in rootMaterial) {
    ikm = mnemonicToSeedSync(rootMaterial.mnemonic)
    contextLabel = `${OMEGA_E2EE_DOMAIN}:account:${rootMaterial.addressIndex ?? 0}:epoch:${keyEpoch}`
  } else {
    if (rootMaterial.prfSeed.length < 32) throw new Error('PRF seed must be at least 32 bytes')
    ikm = rootMaterial.prfSeed
    contextLabel = `${OMEGA_E2EE_DOMAIN}:prf:epoch:${keyEpoch}`
  }

  const baseKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits'])
  const salt = enc.encode(OMEGA_E2EE_DOMAIN)
  const info = enc.encode(contextLabel)
  const derivedBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    baseKey,
    256,
  )
  const privateKeyRaw = new Uint8Array(derivedBits)
  const publicKeyRaw = await derivePublicFromPrivateX25519(privateKeyRaw)

  return {
    privateKeyRaw,
    publicKeyRaw,
    publicKeyHex: bytesToHex(publicKeyRaw),
    publicKeyBase64: toBase64(publicKeyRaw),
  }
}

export type OmegaRecipientRole = 'owner' | 'regulator' | 'search-provider' | 'opex-adapter' | 'peer'

export type OmegaRecipientInput = {
  role: OmegaRecipientRole
  address: `0x${string}`
  encryptionPubKey: Uint8Array | `0x${string}` // 32-byte X25519 public key
}

export type OmegaEncryptedRecipient = {
  role: OmegaRecipientRole
  address: `0x${string}`
  ephemeralPubKey: string // base64 32 bytes (unique per recipient)
  wrapIv: string // base64 12 bytes (unique per recipient -> never reuses IV)
  wrappedDek: string // base64 AES-256-GCM(DEK) including 16-byte auth tag
}

export type OmegaE2eeEnvelope = {
  version: typeof OMEGA_E2EE_VERSION
  cipher: 'AES-256-GCM'
  kex: 'X25519-HKDF-SHA256'
  iv: string // base64 12 bytes (unique 96-bit IV)
  ciphertext: string // base64 encrypted JSON payload (body only, without tag)
  tag: string // base64 16 bytes GCM auth tag
  recipients: OmegaEncryptedRecipient[]
}

export type OmegaSensitiveDocument = {
  filename: string
  mimeType: string
  body: string // UTF-8 text or base64 binary data
  metadata?: Record<string, string | number | boolean>
}

function normalizePubKey(pub: Uint8Array | `0x${string}`): Uint8Array {
  const bytes = typeof pub === 'string' ? hexToBytes(pub) : pub
  if (bytes.length !== 32) throw new Error('Recipient X25519 public key must be 32 bytes')
  return bytes
}

async function deriveWrapKey(sharedSecret: Uint8Array, ephemeralPubRaw: Uint8Array, role: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: ephemeralPubRaw,
      info: enc.encode(`${OMEGA_WRAP_INFO}:${role}`),
    },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/**
 * Encrypts a document (including filename, MIME type, and sensitive metadata) into an omega-e2ee-v1 envelope
 * for one or more recipients. Returns the envelope and its SHA-256 cipherHash for IDocAnchor on RAAKH.
 */
export async function encryptOmegaEnvelope(
  doc: OmegaSensitiveDocument,
  recipients: OmegaRecipientInput[],
): Promise<{ envelope: OmegaE2eeEnvelope; cipherHash: `0x${string}` }> {
  if (!recipients.length) throw new Error('At least one recipient is required')

  // 1. Fresh random 256-bit DEK and unique 96-bit IV
  const dekRaw = crypto.getRandomValues(new Uint8Array(32))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const dekKey = await crypto.subtle.importKey('raw', dekRaw, 'AES-GCM', false, ['encrypt'])

  // 2. Encrypt full sensitive payload (filename, mimeType, metadata, body) so ZERO PII leaks outside ciphertext
  const plaintext = enc.encode(JSON.stringify(doc))
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, dekKey, plaintext))
  const ciphertext = sealed.slice(0, sealed.length - 16)
  const tag = sealed.slice(sealed.length - 16)

  // 3. Wrap DEK independently for each authorized recipient with fresh ephemeral X25519 key + fresh 12-byte wrapIv
  const wrappedRecipients: OmegaEncryptedRecipient[] = []
  for (const r of recipients) {
    const recPubBytes = normalizePubKey(r.encryptionPubKey)
    const recPubKey = await importX25519Public(recPubBytes)

    const eph = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair
    const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey))
    const sharedBits = await crypto.subtle.deriveBits({ name: 'X25519', public: recPubKey }, eph.privateKey, 256)
    const kek = await deriveWrapKey(new Uint8Array(sharedBits), ephPubRaw, r.role)

    const wrapIv = crypto.getRandomValues(new Uint8Array(12))
    const wrappedDek = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapIv, tagLength: 128 }, kek, dekRaw))

    wrappedRecipients.push({
      role: r.role,
      address: r.address,
      ephemeralPubKey: toBase64(ephPubRaw),
      wrapIv: toBase64(wrapIv),
      wrappedDek: toBase64(wrappedDek),
    })
  }

  const envelope: OmegaE2eeEnvelope = {
    version: OMEGA_E2EE_VERSION,
    cipher: 'AES-256-GCM',
    kex: 'X25519-HKDF-SHA256',
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext),
    tag: toBase64(tag),
    recipients: wrappedRecipients,
  }

  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(JSON.stringify(envelope))))
  return { envelope, cipherHash: bytesToHex(digest) }
}

/** Decrypts an omega-e2ee-v1 envelope using the recipient's isolated X25519 private key. */
export async function decryptOmegaEnvelope(
  envelope: OmegaE2eeEnvelope,
  recipientAddress: `0x${string}`,
  recipientX25519PrivateRaw: Uint8Array,
): Promise<OmegaSensitiveDocument> {
  if (envelope.version !== OMEGA_E2EE_VERSION || envelope.cipher !== 'AES-256-GCM') {
    throw new Error(`Unsupported envelope version or cipher: ${envelope.version}`)
  }
  const entry = envelope.recipients.find((r) => r.address.toLowerCase() === recipientAddress.toLowerCase())
  if (!entry) throw new Error(`Envelope has no key slot for recipient ${recipientAddress}`)

  const ephPubRaw = fromBase64(entry.ephemeralPubKey)
  const ephPubKey = await importX25519Public(ephPubRaw)
  const recPrivKey = await importX25519Private(recipientX25519PrivateRaw)

  const sharedBits = await crypto.subtle.deriveBits({ name: 'X25519', public: ephPubKey }, recPrivKey, 256)
  const kek = await deriveWrapKey(new Uint8Array(sharedBits), ephPubRaw, entry.role)

  const wrapIv = fromBase64(entry.wrapIv)
  const wrappedDek = fromBase64(entry.wrappedDek)
  const dekRaw = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: wrapIv, tagLength: 128 }, kek, wrappedDek))

  const dekKey = await crypto.subtle.importKey('raw', dekRaw, 'AES-GCM', false, ['decrypt'])
  const iv = fromBase64(envelope.iv)
  const sealed = concatBytes(fromBase64(envelope.ciphertext), fromBase64(envelope.tag))
  const plainBytes = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, dekKey, sealed))
  return JSON.parse(dec.decode(plainBytes)) as OmegaSensitiveDocument
}

export type OfflineRecoveryBundle = {
  version: 'omega-recovery-v1'
  kdf: 'scrypt'
  salt: string
  iv: string
  ciphertext: string
  createdAt: number
}

/**
 * Creates a password-protected offline recovery bundle for the user's X25519 encryption key history
 * so losing a phone never permanently locks prior encrypted documents (Policy section 3.3).
 */
export async function createOfflineRecoveryBundle(
  password: string,
  keysByEpoch: Array<{ epoch: number; privateKeyHex: `0x${string}`; publicKeyHex: `0x${string}` }>,
): Promise<OfflineRecoveryBundle> {
  if (password.length < 10) throw new Error('Recovery passphrase must be at least 10 characters')
  const salt = crypto.getRandomValues(new Uint8Array(32))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const keyBytes = await scryptAsync(enc.encode(password), salt, { N: 2 ** 15, r: 8, p: 1, dkLen: 32 })
  const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt'])
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, enc.encode(JSON.stringify(keysByEpoch))))
  return {
    version: 'omega-recovery-v1',
    kdf: 'scrypt',
    salt: toBase64(salt),
    iv: toBase64(iv),
    ciphertext: toBase64(sealed),
    createdAt: Date.now(),
  }
}

export async function restoreOfflineRecoveryBundle(
  password: string,
  bundle: OfflineRecoveryBundle,
): Promise<Array<{ epoch: number; privateKeyHex: `0x${string}`; publicKeyHex: `0x${string}` }>> {
  if (bundle.version !== 'omega-recovery-v1' || bundle.kdf !== 'scrypt') {
    throw new Error('Unsupported offline recovery bundle')
  }
  const keyBytes = await scryptAsync(enc.encode(password), fromBase64(bundle.salt), { N: 2 ** 15, r: 8, p: 1, dkLen: 32 })
  const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt'])
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(bundle.iv) }, aesKey, fromBase64(bundle.ciphertext)))
  return JSON.parse(dec.decode(plain))
}
