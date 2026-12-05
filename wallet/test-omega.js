// Independent regression tests for OmegaTheta (Ω.Θ) architecture modules:
// - Modular OmegaPi Provider & RAAKH L2 (919193) safety checks
// - Dual-key isolation (secp256k1 != X25519 via HKDF-SHA256 "OMEGA-E2EE-v1")
// - Multi-recipient omega-e2ee-v1 envelope (AES-256-GCM + unique IV + zero plaintext PII)
// - Offline encrypted recovery bundle for X25519 key history
// - EIP-712 + SIWE page login + Soulbound Login NFT (ERC-5192 locked() == true) + RAM-only session
// - 3-Tier Opex/OTC Policy Engine + AI Agent scoped Session Key + instant kill-switch
import assert from 'node:assert/strict'
import { bytesToHex } from 'viem'
import { mnemonicToAccount } from 'viem/accounts'
import {
  RAAKH_DEVNET_CHAIN_ID,
  assertSafeEndpointUrl,
  buildLoginChallenge,
  createDefaultOmegaConfig,
  createOfflineRecoveryBundle,
  createRamReadSession,
  decryptOmegaEnvelope,
  deriveEncryptionKeyPair,
  encryptOmegaEnvelope,
  evaluateOperationPolicy,
  formatSiweMessage,
  getActiveNetwork,
  restoreOfflineRecoveryBundle,
  revokeAgentSession,
  sendChannelBQuery,
  signLoginChallenge,
  verifyLoginAccess,
} from './lib/omega/index.ts'
import { newMnemonic } from './lib/wallet.ts'

// 1. Provider Config & Endpoint Safety (OmegaPi-ready, zero cloud lock-in)
const cfg = createDefaultOmegaConfig()
assert.equal(cfg.activeChainId, RAAKH_DEVNET_CHAIN_ID)
const activeNet = getActiveNetwork(cfg)
assert.equal(activeNet.id, 919193)
assert.equal(activeNet.opStack, true)
assert.equal(cfg.channelB.enabled, false)
await assert.rejects(() => sendChannelBQuery(cfg, {
  providerAddress: '0x0000000000000000000000000000000000000001',
  encryptedQuery: {},
  sessionPubKey: '0x01',
  sessionSignature: '0x02',
  nonce: '0x03',
  expiresAt: 1,
}), /disabled/)
assert.throws(() => assertSafeEndpointUrl('http://evil.example/rpc'), /Unsafe endpoint/)
assert.throws(() => assertSafeEndpointUrl('https://user:secret@rpc.omega.ir'), /credentials/)
assert.ok(assertSafeEndpointUrl('https://rpc.omega.ir'))
assert.ok(assertSafeEndpointUrl('http://127.0.0.1:8545'))

// 2. Dual-Key Isolation (Forbidden Error #3: signing key NEVER reused for E2EE)
const disposableOwnerMnemonic = newMnemonic()
const disposableRegulatorMnemonic = newMnemonic()
const ownerSigner = mnemonicToAccount(disposableOwnerMnemonic, { addressIndex: 0 })
const regulatorSigner = mnemonicToAccount(disposableRegulatorMnemonic, { addressIndex: 0 })

const ownerEnc0 = await deriveEncryptionKeyPair({ mnemonic: disposableOwnerMnemonic, addressIndex: 0 }, 0)
const ownerEnc1 = await deriveEncryptionKeyPair({ mnemonic: disposableOwnerMnemonic, addressIndex: 0 }, 1)
const regulatorEnc = await deriveEncryptionKeyPair({ mnemonic: disposableRegulatorMnemonic, addressIndex: 0 }, 0)

assert.equal(ownerEnc0.privateKeyRaw.length, 32)
assert.equal(ownerEnc0.publicKeyRaw.length, 32)
assert.notEqual(bytesToHex(ownerEnc0.privateKeyRaw), bytesToHex(ownerSigner.getHdKey().privateKey))
assert.notEqual(ownerEnc0.publicKeyHex, ownerEnc1.publicKeyHex) // key rotation produces fresh branch

// Also test PRF seed derivation (for Passkey / hardware-backed flows)
const prfSeed = crypto.getRandomValues(new Uint8Array(32))
const prfEnc = await deriveEncryptionKeyPair({ prfSeed }, 0)
assert.equal(prfEnc.publicKeyRaw.length, 32)

// 3. Multi-Recipient omega-e2ee-v1 Envelope (Forbidden Errors #4 and #6)
const sensitiveDoc = {
  filename: 'kyc-national-id-1234567890.pdf',
  mimeType: 'application/pdf',
  body: 'CONFIDENTIAL_KYC_AND_OTC_CONTRACT_PAYLOAD',
  metadata: { nationalId: '0012345678', iban: 'IR000000000000000000000000' },
}
const { envelope: env1, cipherHash: hash1 } = await encryptOmegaEnvelope(sensitiveDoc, [
  { role: 'owner', address: ownerSigner.address, encryptionPubKey: ownerEnc0.publicKeyRaw },
  { role: 'regulator', address: regulatorSigner.address, encryptionPubKey: regulatorEnc.publicKeyHex },
])
const { envelope: env2 } = await encryptOmegaEnvelope(sensitiveDoc, [
  { role: 'owner', address: ownerSigner.address, encryptionPubKey: ownerEnc0.publicKeyRaw },
])

// Unique IV on every encryption & unique wrapIv per recipient
assert.notEqual(env1.iv, env2.iv)
assert.notEqual(env1.recipients[0].wrapIv, env1.recipients[1].wrapIv)
assert.notEqual(env1.recipients[0].ephemeralPubKey, env1.recipients[1].ephemeralPubKey)
assert.match(hash1, /^0x[0-9a-f]{64}$/)

// Zero plaintext filename or PII outside ciphertext
const rawEnvelopeJson = JSON.stringify(env1)
assert.ok(!rawEnvelopeJson.includes('kyc-national-id'))
assert.ok(!rawEnvelopeJson.includes('0012345678'))
assert.ok(!rawEnvelopeJson.includes('IR000000000000000000000000'))
assert.ok(!rawEnvelopeJson.includes('CONFIDENTIAL_KYC'))

// Both authorized recipients decrypt identically; unauthorized recipient fails
const decByOwner = await decryptOmegaEnvelope(env1, ownerSigner.address, ownerEnc0.privateKeyRaw)
const decByRegulator = await decryptOmegaEnvelope(env1, regulatorSigner.address, regulatorEnc.privateKeyRaw)
assert.deepEqual(decByOwner, sensitiveDoc)
assert.deepEqual(decByRegulator, sensitiveDoc)
await assert.rejects(() => decryptOmegaEnvelope(env1, ownerSigner.address, ownerEnc1.privateKeyRaw))

// Tampered ciphertext rejected by AES-GCM tag
const tampered = structuredClone(env1)
tampered.ciphertext = env2.ciphertext
await assert.rejects(() => decryptOmegaEnvelope(tampered, ownerSigner.address, ownerEnc0.privateKeyRaw))

// 4. Offline Recovery Bundle (Policy section 3.3)
const recovery = await createOfflineRecoveryBundle('strong-test-passphrase-2026', [
  { epoch: 0, privateKeyHex: bytesToHex(ownerEnc0.privateKeyRaw), publicKeyHex: ownerEnc0.publicKeyHex },
])
const restored = await restoreOfflineRecoveryBundle('strong-test-passphrase-2026', recovery)
assert.equal(restored[0].publicKeyHex, ownerEnc0.publicKeyHex)
await assert.rejects(() => restoreOfflineRecoveryBundle('wrong-passphrase-2026', recovery))

// 5. Page Login Challenge + RAM-only Session + Soulbound Login NFT Checks (Forbidden Errors #1, #2, #5)
const nowSec = 1_800_000_000
const ramSession = await createRamReadSession(600, nowSec)
assert.equal(ramSession.isAlive(nowSec), true)
const qSig = await ramSession.signQuery(new TextEncoder().encode('private-query'))
assert.match(qSig, /^0x[0-9a-f]+$/)

const challenge = buildLoginChallenge({
  domain: 'portal.omega.ir',
  address: ownerSigner.address,
  sessionPubKey: ramSession.publicKeyHex,
  chainId: RAAKH_DEVNET_CHAIN_ID,
  ttlSeconds: 300,
  nowSec,
})
const siweText = formatSiweMessage(challenge)
assert.ok(siweText.includes('portal.omega.ir'))
assert.ok(siweText.includes(`Chain ID: ${RAAKH_DEVNET_CHAIN_ID}`))

const loginSig = await signLoginChallenge(ownerSigner, challenge)
const validPass = {
  tokenId: 42n,
  locked: true, // ERC-5192 Soulbound
  roleBitmap: 0b101n,
  kycTier: 2,
  expiresAt: BigInt(nowSec + 86400),
  revoked: false,
  encryptionPubKey: ownerEnc0.publicKeyHex,
}

const usedNonces = new Set()
const okRes = await verifyLoginAccess(challenge, loginSig, validPass, {
  expectedDomain: 'portal.omega.ir',
  expectedChainId: RAAKH_DEVNET_CHAIN_ID,
  requiredRoleMask: 0b001n,
  minKycTier: 2,
  usedNonces,
  nowSec,
})
assert.equal(okRes.ok, true)
assert.equal(okRes.encryptionPubKey, ownerEnc0.publicKeyHex)

// Replay same nonce MUST be rejected (Rule #1)
const replayRes = await verifyLoginAccess(challenge, loginSig, validPass, {
  expectedDomain: 'portal.omega.ir',
  expectedChainId: RAAKH_DEVNET_CHAIN_ID,
  usedNonces,
  nowSec,
})
assert.equal(replayRes.ok, false)
assert.match(replayRes.reason, /Nonce replay/)

// Transferable Login NFT (locked == false) MUST be rejected (Rule #2)
const transferableRes = await verifyLoginAccess(challenge, loginSig, { ...validPass, locked: false }, {
  expectedDomain: 'portal.omega.ir',
  expectedChainId: RAAKH_DEVNET_CHAIN_ID,
  usedNonces: new Set(),
  nowSec,
})
assert.equal(transferableRes.ok, false)
assert.match(transferableRes.reason, /transferable/)

// Wrong domain MUST be rejected (Rule #1)
const badDomainRes = await verifyLoginAccess(challenge, loginSig, validPass, {
  expectedDomain: 'phishing.example',
  expectedChainId: RAAKH_DEVNET_CHAIN_ID,
  usedNonces: new Set(),
  nowSec,
})
assert.equal(badDomainRes.ok, false)

// RAM session wipe permanently invalidates signing (Rule #5)
ramSession.wipe()
assert.equal(ramSession.isAlive(nowSec), false)
await assert.rejects(() => ramSession.signQuery(new Uint8Array([1, 2, 3])), /expired or wiped/)

// 6. 3-Tier Opex/OTC Policy Engine & AI Agent Scoped Session Key + Kill-Switch
const thresholds = { tier1MaxWei: 10n ** 17n, tier2MaxWei: 5n * 10n ** 18n } // 0.1 ETH micro, 5 ETH medium
const opexContract = '0x1111111111111111111111111111111111111111'
let aiSession = {
  id: 'sess-hushangiz-01',
  agentLabel: 'Hushangiz-Ops',
  chainId: RAAKH_DEVNET_CHAIN_ID,
  allowedTargets: [opexContract],
  allowedSelectors: ['0xa9059cbb'],
  maxValuePerTxWei: 5n * 10n ** 16n,
  maxTotalValueWei: 10n ** 17n,
  spentValueWei: 0n,
  expiresAt: nowSec + 3600,
  revoked: false,
}

// Micro op within AI session bounds -> Tier 1 allowed for agent
const d1 = evaluateOperationPolicy({ chainId: RAAKH_DEVNET_CHAIN_ID, to: opexContract, valueWei: 2n * 10n ** 16n, data: '0xa9059cbb0000' }, thresholds, aiSession, nowSec)
assert.equal(d1.tier, 1)
assert.equal(d1.allowedForAgent, true)

// Disallowed selector -> escalated to Tier 2 human approval
const dBadSel = evaluateOperationPolicy({ chainId: RAAKH_DEVNET_CHAIN_ID, to: opexContract, valueWei: 1n, data: '0x095ea7b30000' }, thresholds, aiSession, nowSec)
assert.equal(dBadSel.tier, 2)
assert.equal(dBadSel.allowedForAgent, false)

// Instant kill-switch blocks AI agent immediately
aiSession = revokeAgentSession(aiSession)
const dRevoked = evaluateOperationPolicy({ chainId: RAAKH_DEVNET_CHAIN_ID, to: opexContract, valueWei: 1n, data: '0xa9059cbb0000' }, thresholds, aiSession, nowSec)
assert.equal(dRevoked.tier, 2)
assert.equal(dRevoked.allowedForAgent, false)

// Heavy OTC op > tier2MaxWei -> Tier 3 (Tardi Cold QR / Multisig)
const dHeavy = evaluateOperationPolicy({ chainId: RAAKH_DEVNET_CHAIN_ID, to: opexContract, valueWei: 10n * 10n ** 18n }, thresholds, aiSession, nowSec)
assert.equal(dHeavy.tier, 3)
assert.equal(dHeavy.allowedForAgent, false)

// Admin / key rotation always requires human approval even if value = 0
const dAdmin = evaluateOperationPolicy({ chainId: RAAKH_DEVNET_CHAIN_ID, to: opexContract, valueWei: 0n, isAdminOrKeyRotation: true }, thresholds, aiSession, nowSec)
assert.equal(dAdmin.tier, 2)
assert.equal(dAdmin.allowedForAgent, false)

console.log('OmegaTheta policy, dual-key E2EE, Soulbound Login NFT, RAM session and 3-tier AI guardrails ok')
