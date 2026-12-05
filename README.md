# OmegaTheta (Ω.Θ)

Official Omega Ecosystem Wallet distribution — **Powered by [CID Wallet](https://github.com/SoheilNikzad/CID-Wallet)**.

## Architecture

- **Upstream Base:** `backmeupplz/plainwallet` (MIT)
- **Core Wallet:** `SoheilNikzad/CID-Wallet` (MIT) — all core wallet, E2EE (`omega-e2ee-v1`), CID v2 identity/messaging, AI Agent MCP bridge, and Tardi cold QR code lives here.
- **This Repository (`SoheilNikzad/OmegaTheta`):** Applies the official `Ω.Θ` Bitcoin-orange (`#F7931A`) branding overlay, RAAKH L2 / Omega Pi defaults, and explicit `Powered by CID Wallet` attribution, and automatically syncs from `SoheilNikzad/CID-Wallet` via GitHub Actions.

## Local Sync, Build & Verification

```bash
node scripts/sync-from-cid-wallet.mjs
cd wallet && npm ci && npm run build && npm test
cd .. && node --test test-omegatheta-distribution.js
```
