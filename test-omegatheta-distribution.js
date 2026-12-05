import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const syncState = JSON.parse(readFileSync('SYNC_STATE.json', 'utf8'))
assert.equal(syncState.sourceRepo, 'SoheilNikzad/CID-Wallet')
assert.match(syncState.commitSha, /^[0-9a-f]{40}$/)

const wxt = readFileSync('wallet/wxt.config.ts', 'utf8')
assert.ok(wxt.includes("name: 'OmegaTheta (Ω.Θ)'"))
assert.ok(wxt.includes("id: 'omegatheta@omega.ir'"))

const inpage = readFileSync('wallet/entrypoints/inpage.content.ts', 'utf8')
assert.ok(inpage.includes('isOmegaTheta: true'))
assert.ok(inpage.includes('isCidWallet: true'))
assert.ok(inpage.includes("rdns: 'ir.omega.theta'"))

const popupHtml = readFileSync('wallet/entrypoints/popup/index.html', 'utf8')
assert.ok(popupHtml.includes('<title>OmegaTheta (Ω.Θ)</title>'))
assert.ok(popupHtml.includes('Powered by CID Wallet'))
assert.ok(popupHtml.includes('https://github.com/SoheilNikzad/CID-Wallet'))

const iconSvg = readFileSync('wallet/assets/icon.svg', 'utf8')
assert.ok(iconSvg.includes('#F7931A'))

const manifest = JSON.parse(readFileSync('wallet/.output/chrome-mv3/manifest.json', 'utf8'))
assert.equal(manifest.name, 'OmegaTheta (Ω.Θ)')

console.log('OmegaTheta distribution overlay, branding, manifest and Powered-by-CID-Wallet attribution ok')
