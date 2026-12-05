import { execFileSync } from 'node:child_process'
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const rootDir = resolve(import.meta.dirname, '..')
const walletDir = join(rootDir, 'wallet')
const brand = JSON.parse(readFileSync(join(rootDir, 'overlay/branding.json'), 'utf8'))

const localIdx = process.argv.indexOf('--local')
const sourcePathOrUrl = localIdx !== -1 && process.argv[localIdx + 1]
  ? resolve(process.argv[localIdx + 1])
  : brand.upstreamCoreRepo

const tmp = mkdtempSync(join(tmpdir(), 'cid-wallet-sync-'))
try {
  execFileSync('git', ['clone', '--depth', '1', '--branch', 'main', sourcePathOrUrl, tmp], { stdio: 'inherit' })
  const commitSha = execFileSync('git', ['-C', tmp, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim()
  const commitShort = commitSha.slice(0, 7)
  const commitSubject = execFileSync('git', ['-C', tmp, 'log', '-1', '--pretty=%s'], { encoding: 'utf8' }).trim()

  // Preserve wallet/node_modules if present locally to keep rebuilds fast
  const hadNodeModules = existsSync(join(walletDir, 'node_modules'))
  const savedNodeModules = join(tmpdir(), `omega-nm-${Date.now()}`)
  if (hadNodeModules) cpSync(join(walletDir, 'node_modules'), savedNodeModules, { recursive: true })

  rmSync(walletDir, { recursive: true, force: true })
  cpSync(tmp, walletDir, {
    recursive: true,
    filter: (src) => !src.includes('/.git') && !src.endsWith('/.git') && !src.includes('/node_modules') && !src.includes('/.output') && !src.includes('/.wxt') && !src.includes('/appstore') && !src.endsWith('/appstore') && !src.includes('/fastlane') && !src.endsWith('/fastlane'),
  })

  if (hadNodeModules) {
    cpSync(savedNodeModules, join(walletDir, 'node_modules'), { recursive: true })
    rmSync(savedNodeModules, { recursive: true, force: true })
  }

  writeFileSync(
    join(rootDir, 'SYNC_STATE.json'),
    JSON.stringify({
      sourceRepo: 'SoheilNikzad/CID-Wallet',
      branch: 'main',
      commitSha,
      commitShort,
      commitSubject,
      syncedAt: new Date().toISOString(),
      attribution: brand.attributionText,
    }, null, 2) + '\n',
  )

  execFileSync('node', [join(rootDir, 'scripts/apply-omega-overlay.mjs')], { stdio: 'inherit' })
  console.log(`Synced OmegaTheta from CID-Wallet @ ${commitShort}`)
} finally {
  rmSync(tmp, { recursive: true, force: true })
}
