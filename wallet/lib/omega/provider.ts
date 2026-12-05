// Modular OmegaPi Provider & RAAKH L2 network configuration (zero cloud lock-in, zero hardcoded vendor keys).
// Supports local Anvil / public EVM testnets now and seamless drop-in cutover to Omega Pi (Ω.Π) later.

export type OmegaNetworkPreset = {
  id: number
  name: string
  symbol: string
  opStack: boolean
  testnet: boolean
  rpc: string
  bundlerUrl?: string
  paymasterUrl?: string
  explorerUrl?: string
}

export type OmegaContractsConfig = {
  loginNft?: `0x${string}`
  serviceRegistry?: `0x${string}`
  docAnchor?: `0x${string}`
}

export type OmegaProviderConfig = {
  activeChainId: number
  networks: OmegaNetworkPreset[]
  // Channel B: stateless E2EE query extension behind Omega Pi eRPC (disabled until Omega Pi endpoint is live)
  channelB: {
    enabled: boolean
    method: 'omega_e2eeQuery'
    maxInlineBytes: number
  }
  // Dedicated Omega IPFS Node (Kubo) strictly for encrypted envelopes (never plaintext)
  ipfs: {
    gatewayUrl: string
    apiUrl?: string
    searchTtlSeconds: number
  }
  contracts: Record<number, OmegaContractsConfig>
}

export const RAAKH_DEVNET_CHAIN_ID = 919193

export const DEFAULT_OMEGA_NETWORKS: OmegaNetworkPreset[] = [
  {
    id: RAAKH_DEVNET_CHAIN_ID,
    name: 'RAAKH L2 (Devnet)',
    symbol: 'ETH',
    opStack: true,
    testnet: true,
    rpc: 'http://127.0.0.1:8545', // Local/dev placeholder; replace with Omega Pi eRPC URL at cutover
  },
  {
    id: 11155111,
    name: 'Ethereum Sepolia',
    symbol: 'ETH',
    opStack: false,
    testnet: true,
    rpc: 'https://ethereum-sepolia-rpc.publicnode.com',
  },
  {
    id: 80002,
    name: 'Polygon Amoy',
    symbol: 'POL',
    opStack: false,
    testnet: true,
    rpc: 'https://rpc-amoy.polygon.technology',
  },
  {
    id: 31337,
    name: 'Local Anvil',
    symbol: 'ETH',
    opStack: false,
    testnet: true,
    rpc: 'http://127.0.0.1:8545',
  },
]

export function createDefaultOmegaConfig(overrides?: Partial<OmegaProviderConfig>): OmegaProviderConfig {
  return {
    activeChainId: overrides?.activeChainId ?? RAAKH_DEVNET_CHAIN_ID,
    networks: overrides?.networks ?? DEFAULT_OMEGA_NETWORKS.map((n) => ({ ...n })),
    channelB: {
      enabled: overrides?.channelB?.enabled ?? false,
      method: 'omega_e2eeQuery',
      maxInlineBytes: overrides?.channelB?.maxInlineBytes ?? 128 * 1024,
    },
    ipfs: {
      gatewayUrl: overrides?.ipfs?.gatewayUrl ?? 'http://127.0.0.1:8080/ipfs',
      apiUrl: overrides?.ipfs?.apiUrl ?? 'http://127.0.0.1:5001/api/v0',
      searchTtlSeconds: overrides?.ipfs?.searchTtlSeconds ?? 900,
    },
    contracts: overrides?.contracts ?? {},
  }
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])

/** Validates an endpoint URL: allows https anywhere, allows http ONLY on loopback for local development. */
export function assertSafeEndpointUrl(rawUrl: string, allowLoopbackHttp = true): URL {
  let url: URL
  try {
    url = new URL(rawUrl)
  } catch {
    throw new Error(`Invalid endpoint URL: ${rawUrl}`)
  }
  if (url.username || url.password) {
    throw new Error('Endpoint URL must not embed credentials')
  }
  if (url.protocol === 'https:') return url
  if (allowLoopbackHttp && url.protocol === 'http:' && LOCAL_HOSTS.has(url.hostname)) return url
  throw new Error(`Unsafe endpoint protocol or host: ${url.protocol}//${url.hostname}`)
}

export function getActiveNetwork(config: OmegaProviderConfig): OmegaNetworkPreset {
  const net = config.networks.find((n) => n.id === config.activeChainId)
  if (!net) throw new Error(`Unknown Omega chainId: ${config.activeChainId}`)
  assertSafeEndpointUrl(net.rpc)
  return net
}

export type ChannelBQueryPayload = {
  providerAddress: `0x${string}`
  encryptedQuery: unknown
  sessionPubKey: string
  sessionSignature: string
  nonce: string
  expiresAt: number
}

/** Sends a signed stateless E2EE query over Channel B (omega_e2eeQuery) behind Omega Pi eRPC. */
export async function sendChannelBQuery<T = unknown>(
  config: OmegaProviderConfig,
  payload: ChannelBQueryPayload,
  fetchImpl: typeof fetch = fetch,
): Promise<T> {
  if (!config.channelB.enabled) {
    throw new Error('Channel B (omega_e2eeQuery) is disabled in current provider config')
  }
  const net = getActiveNetwork(config)
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: Date.now(),
    method: config.channelB.method,
    params: [payload],
  })
  const res = await fetchImpl(net.rpc, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    redirect: 'error',
    body,
  })
  if (!res.ok) throw new Error(`Channel B RPC HTTP ${res.status}`)
  const json = (await res.json()) as { result?: T; error?: { code: number; message: string } }
  if (json.error) throw new Error(`Channel B RPC error ${json.error.code}: ${json.error.message}`)
  return json.result as T
}
