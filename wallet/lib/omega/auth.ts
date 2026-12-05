// Page login challenge (EIP-712 + SIWE), Soulbound Login NFT (ERC-721 + ERC-5192) verification,
// and RAM-only ephemeral read/query session keys.
// Implements OMEGA Architecture Policy sections 3.2, 7 (Rules #1, #2, #5) and 8.

import { bytesToHex, verifyTypedData, type LocalAccount } from 'viem'
import { RAAKH_DEVNET_CHAIN_ID } from './provider.ts'

export const LOGIN_NFT_ABI = [
  {
    type: 'function',
    name: 'locked',
    stateMutability: 'view',
    inputs: [{ name: 'tokenId', type: 'uint256' }],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'getPass',
    stateMutability: 'view',
    inputs: [{ name: 'user', type: 'address' }],
    outputs: [
      { name: 'tokenId', type: 'uint256' },
      { name: 'roleBitmap', type: 'uint256' },
      { name: 'kycTier', type: 'uint8' },
      { name: 'expiresAt', type: 'uint64' },
      { name: 'revoked', type: 'bool' },
      { name: 'encryptionPubKey', type: 'bytes32' },
    ],
  },
  {
    type: 'function',
    name: 'verifyAccess',
    stateMutability: 'view',
    inputs: [
      { name: 'user', type: 'address' },
      { name: 'requiredRole', type: 'uint256' },
      { name: 'minKyc', type: 'uint8' },
    ],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'rotateEncryptionKey',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'newPubKey', type: 'bytes32' }],
    outputs: [],
  },
] as const

export const SERVICE_REGISTRY_ABI = [
  {
    type: 'function',
    name: 'getProvider',
    stateMutability: 'view',
    inputs: [{ name: 'provider', type: 'address' }],
    outputs: [
      { name: 'serviceType', type: 'bytes32' },
      { name: 'encryptionPubKey', type: 'bytes32' },
      { name: 'rpcNamespace', type: 'string' },
      { name: 'active', type: 'bool' },
    ],
  },
] as const

export const DOC_ANCHOR_ABI = [
  {
    type: 'function',
    name: 'anchor',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'docType', type: 'bytes32' },
      { name: 'ipfsCid', type: 'string' },
      { name: 'cipherHash', type: 'bytes32' },
    ],
    outputs: [{ name: 'docId', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'getUserDocs',
    stateMutability: 'view',
    inputs: [
      { name: 'user', type: 'address' },
      { name: 'offset', type: 'uint256' },
      { name: 'limit', type: 'uint256' },
    ],
    outputs: [{ name: '', type: 'uint256[]' }],
  },
] as const

export type OmegaLoginChallenge = {
  domain: string
  chainId: number
  address: `0x${string}`
  nonce: string
  issuedAt: number // unix seconds
  expiresAt: number // unix seconds
  sessionPubKey: `0x${string}`
}

export type RamReadSession = {
  publicKeyHex: `0x${string}`
  expiresAt: number
  signQuery: (payloadBytes: Uint8Array) => Promise<`0x${string}`>
  wipe: () => void
  isAlive: (nowSec?: number) => boolean
}

/**
 * Generates an ephemeral ECDSA P-256 read/query session key held STRICTLY in RAM (extractable: false).
 * Cannot be persisted to localStorage/IndexedDB (Policy Rule #5) and vanishes on tab close or wipe().
 */
export async function createRamReadSession(ttlSeconds = 900, nowSec = Math.floor(Date.now() / 1000)): Promise<RamReadSession> {
  if (ttlSeconds <= 0 || ttlSeconds > 86400) throw new Error('RAM session TTL must be between 1s and 86400s')
  let pair: CryptoKeyPair | null = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false, // non-extractable private key!
    ['sign', 'verify'],
  )) as CryptoKeyPair

  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
  const publicKeyHex = bytesToHex(pubRaw)
  const expiresAt = nowSec + ttlSeconds

  return {
    publicKeyHex,
    expiresAt,
    isAlive(currentSec = Math.floor(Date.now() / 1000)) {
      return pair !== null && currentSec < expiresAt
    },
    async signQuery(payloadBytes: Uint8Array): Promise<`0x${string}`> {
      const current = Math.floor(Date.now() / 1000)
      if (!pair || current >= expiresAt) throw new Error('RAM read session expired or wiped')
      const sig = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, payloadBytes),
      )
      return bytesToHex(sig)
    },
    wipe() {
      pair = null
    },
  }
}

export function buildLoginChallenge(params: {
  domain: string
  address: `0x${string}`
  sessionPubKey: `0x${string}`
  chainId?: number
  ttlSeconds?: number
  nowSec?: number
}): OmegaLoginChallenge {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000)
  const ttl = params.ttlSeconds ?? 300
  const nonceBytes = crypto.getRandomValues(new Uint8Array(16))
  return {
    domain: params.domain,
    chainId: params.chainId ?? RAAKH_DEVNET_CHAIN_ID,
    address: params.address,
    nonce: bytesToHex(nonceBytes),
    issuedAt: nowSec,
    expiresAt: nowSec + ttl,
    sessionPubKey: params.sessionPubKey,
  }
}

export function loginChallengeTypedData(challenge: OmegaLoginChallenge) {
  return {
    domain: {
      name: 'OmegaTheta Login',
      version: '1',
      chainId: challenge.chainId,
    },
    types: {
      OmegaLoginChallenge: [
        { name: 'domain', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'address', type: 'address' },
        { name: 'nonce', type: 'string' },
        { name: 'issuedAt', type: 'uint64' },
        { name: 'expiresAt', type: 'uint64' },
        { name: 'sessionPubKey', type: 'bytes' },
      ],
    },
    primaryType: 'OmegaLoginChallenge' as const,
    message: {
      domain: challenge.domain,
      chainId: BigInt(challenge.chainId),
      address: challenge.address,
      nonce: challenge.nonce,
      issuedAt: BigInt(challenge.issuedAt),
      expiresAt: BigInt(challenge.expiresAt),
      sessionPubKey: challenge.sessionPubKey,
    },
  }
}

/** Formats an EIP-4361 (SIWE) human-readable login message bound to the exact domain, chainId, and nonce. */
export function formatSiweMessage(challenge: OmegaLoginChallenge): string {
  return [
    `${challenge.domain} wants you to sign in with your OmegaTheta account:`,
    challenge.address,
    '',
    'Sign in to activate RAM-only query session and verify your Soulbound Login NFT.',
    '',
    `URI: https://${challenge.domain}`,
    'Version: 1',
    `Chain ID: ${challenge.chainId}`,
    `Nonce: ${challenge.nonce}`,
    `Issued At: ${new Date(challenge.issuedAt * 1000).toISOString()}`,
    `Expiration Time: ${new Date(challenge.expiresAt * 1000).toISOString()}`,
    `Resources:`,
    `- urn:omega:session-pubkey:${challenge.sessionPubKey}`,
  ].join('\n')
}

export async function signLoginChallenge(account: LocalAccount, challenge: OmegaLoginChallenge): Promise<`0x${string}`> {
  const td = loginChallengeTypedData(challenge)
  return account.signTypedData(td)
}

export type OnChainLoginPass = {
  tokenId: bigint
  locked: boolean // ERC-5192: MUST be true (non-transferable / Soulbound)
  roleBitmap: bigint
  kycTier: number
  expiresAt: bigint // unix seconds
  revoked: boolean
  encryptionPubKey: `0x${string}` // bytes32 X25519 pubkey
}

export type LoginVerificationPolicy = {
  expectedDomain: string
  expectedChainId: number
  requiredRoleMask?: bigint
  minKycTier?: number
  usedNonces: Set<string>
  nowSec?: number
}

/**
 * Full 3-step verification required by Policy section 3.2 & Forbidden Errors #1 and #2:
 * Never trusts Login NFT ownership alone; enforces fresh domain/chainId/nonce signature + ERC-5192 Soulbound lock.
 */
export async function verifyLoginAccess(
  challenge: OmegaLoginChallenge,
  signature: `0x${string}`,
  pass: OnChainLoginPass,
  policy: LoginVerificationPolicy,
): Promise<{ ok: true; encryptionPubKey: `0x${string}`; tokenId: bigint } | { ok: false; reason: string }> {
  const nowSec = policy.nowSec ?? Math.floor(Date.now() / 1000)

  if (challenge.domain !== policy.expectedDomain) return { ok: false, reason: 'Domain mismatch' }
  if (challenge.chainId !== policy.expectedChainId) return { ok: false, reason: 'Chain ID mismatch' }
  if (nowSec >= challenge.expiresAt) return { ok: false, reason: 'Challenge expired' }
  if (challenge.issuedAt > nowSec + 60) return { ok: false, reason: 'Challenge issued in the future' }
  if (policy.usedNonces.has(challenge.nonce)) return { ok: false, reason: 'Nonce replay detected' }

  // Verify EIP-712 signature belongs to exact challenge.address
  const td = loginChallengeTypedData(challenge)
  const validSig = await verifyTypedData({
    address: challenge.address,
    domain: td.domain,
    types: td.types,
    primaryType: td.primaryType,
    message: td.message,
    signature,
  }).catch(() => false)
  if (!validSig) return { ok: false, reason: 'Invalid wallet signature' }

  // On-chain Soulbound Login NFT checks
  if (pass.tokenId <= 0n) return { ok: false, reason: 'No active Login NFT found' }
  if (!pass.locked) return { ok: false, reason: 'Login NFT is transferable (ERC-5192 locked() must be true)' }
  if (pass.revoked) return { ok: false, reason: 'Login NFT has been revoked' }
  if (BigInt(nowSec) >= pass.expiresAt) return { ok: false, reason: 'Login NFT expired' }

  const minKyc = policy.minKycTier ?? 0
  if (pass.kycTier < minKyc) return { ok: false, reason: `Insufficient KYC tier (${pass.kycTier} < ${minKyc})` }

  const reqRole = policy.requiredRoleMask ?? 0n
  if ((pass.roleBitmap & reqRole) !== reqRole) return { ok: false, reason: 'Insufficient role permissions on Login NFT' }

  if (!/^0x[0-9a-fA-F]{64}$/.test(pass.encryptionPubKey) || /^0x0+$/.test(pass.encryptionPubKey)) {
    return { ok: false, reason: 'Missing valid X25519 encryption public key on Login NFT' }
  }

  policy.usedNonces.add(challenge.nonce)
  return { ok: true, encryptionPubKey: pass.encryptionPubKey, tokenId: pass.tokenId }
}
