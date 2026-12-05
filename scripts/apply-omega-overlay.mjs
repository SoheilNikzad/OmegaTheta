import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

const rootDir = resolve(import.meta.dirname, '..')
const walletDir = join(rootDir, 'wallet')
const overlayDir = join(rootDir, 'overlay')
const brand = JSON.parse(readFileSync(join(overlayDir, 'branding.json'), 'utf8'))

// 1. Copy OmegaTheta (Ω.Θ) Bitcoin-orange vector & PNG icons
mkdirSync(join(walletDir, 'assets'), { recursive: true })
mkdirSync(join(walletDir, 'public/icon'), { recursive: true })
copyFileSync(join(overlayDir, 'assets/icon.svg'), join(walletDir, 'assets/icon.svg'))
for (const sz of [16, 32, 48, 128]) {
  copyFileSync(join(overlayDir, `public/icon/${sz}.png`), join(walletDir, `public/icon/${sz}.png`))
}

// 2. Patch wxt.config.ts for OmegaTheta extension manifest
const wxtPath = join(walletDir, 'wxt.config.ts')
let wxt = readFileSync(wxtPath, 'utf8')
wxt = wxt
  .replace(/name:\s*'[^']+'/, `name: '${brand.name}'`)
  .replace(/id:\s*'[^']+'/, `id: '${brand.firefoxId}'`)
  .replace(/default_title:\s*'[^']+'/, `default_title: '${brand.name}'`)
writeFileSync(wxtPath, wxt)

// 3. Patch entrypoints/inpage.content.ts for EIP-6963 OmegaTheta identity
const inpagePath = join(walletDir, 'entrypoints/inpage.content.ts')
let inpage = readFileSync(inpagePath, 'utf8')
if (!inpage.includes('isOmegaTheta:')) {
  inpage = inpage.replace('isCidWallet: true,', 'isOmegaTheta: true,\n      isCidWallet: true,')
}
inpage = inpage
  .replace(/name:\s*'CID Wallet'/, `name: '${brand.name}'`)
  .replace(/rdns:\s*'info\.soheil\.cidwallet'/, `rdns: '${brand.rdns}'`)
writeFileSync(inpagePath, inpage)

// 4. Patch entrypoints/popup/index.html title + clear "Powered by CID Wallet" attribution footer
const popupHtmlPath = join(walletDir, 'entrypoints/popup/index.html')
let popupHtml = readFileSync(popupHtmlPath, 'utf8')
popupHtml = popupHtml.replace(/<title>[^<]*<\/title>/, `<title>${brand.name}</title>`)
const footerSnippet = `    <footer id="omega-attribution" style="text-align:center;font:500 11px/1.4 system-ui,sans-serif;padding:6px 8px;opacity:.75;border-top:1px solid rgba(128,128,128,.2);">${brand.symbol} ${brand.shortName} · <a href="${brand.attributionRepo}" target="_blank" rel="noreferrer" style="color:inherit;text-decoration:underline;">${brand.attributionText}</a></footer>`
if (!popupHtml.includes('id="omega-attribution"')) {
  popupHtml = popupHtml.replace('<script type="module" src="./main.ts"></script>', `${footerSnippet}\n    <script type="module" src="./main.ts"></script>`)
}
writeFileSync(popupHtmlPath, popupHtml)

console.log(`Applied ${brand.name} overlay (${brand.attributionText}) onto wallet/`)
