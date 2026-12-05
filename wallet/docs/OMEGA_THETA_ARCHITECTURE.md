# OmegaTheta (Ω.Θ) — Architecture & Policy Alignment

OmegaTheta (Ω.Θ) is a public MIT-licensed fork of `backmeupplz/plainwallet` extended as the unified wallet, cryptographic identity, and AI-agent signing foundation for the Omega ecosystem (Hushangiz CID v2, OPEX & OTC desk, Tardi cold wallet companion, and Omega Pi / RAAKH L2 infrastructure).

## Core Modules Added in Phase 1 (`lib/omega/`)

- `lib/omega/provider.ts` — Modular OmegaPi (`Ω.Π`) provider configuration, RAAKH L2 (`OP-Stack`, `chainId: 919193`) + testnets, Channel B (`omega_e2eeQuery`) client, Omega IPFS endpoint config, and URL safety validation.
- `lib/omega/e2ee.ts` — Strict dual-key separation (`secp256k1` signing branch isolated from `X25519` derived via `HKDF-SHA256`, domain `"OMEGA-E2EE-v1"`), multi-recipient `omega-e2ee-v1` envelope (`AES-256-GCM` with unique 96-bit IV + per-recipient ephemeral `X25519` ECDH & unique `wrapIv`), SHA-256 `cipherHash` for `IDocAnchor`, and password-protected offline recovery bundle.
- `lib/omega/auth.ts` — RAAKH L2 contract ABIs (`ILoginNFT`, `IServiceRegistry`, `IDocAnchor`), EIP-712 + SIWE (EIP-4361) page login challenge, non-extractable RAM-only query session keys, and strict Soulbound Login NFT (`ERC-5192 locked() == true`) verification.
- `lib/omega/policy.ts` — Multi-tier approval & AI agent scoped session key policy engine (Tier 0 RAM read, Tier 1 AI micro session with contract/selector/cap/TTL/kill-switch, Tier 2 human/passkey, Tier 3 Tardi cold QR / Safe Multisig).

## Verification

Run `npm test` and `npm run build` to verify both upstream Plain Wallet invariants (12 test suites) and `test-omega.js` (Omega Architecture Policy & 7 Forbidden Errors suite).
