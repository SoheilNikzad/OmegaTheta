// Multi-tier approval & AI Agent Session Key policy engine for Opex, OTC desk, Tardi cold wallet, and Hushangiz MCP.
// - Tier 0: Read / E2EE query (RAM-only session key, zero signing popups)
// - Tier 1: Micro operations -> AI Agent scoped Session Key (target allowlist, selector allowlist, value cap, TTL, instant revoke)
// - Tier 2: Medium operations -> Human explicit approval (Passkey / Secure Enclave / Root Wallet)
// - Tier 3: Heavy operations -> Air-gapped Tardi cold QR signature or Safe Multisig

export type ApprovalTier = 0 | 1 | 2 | 3

export type AgentSessionPolicy = {
  id: string
  agentLabel: string
  chainId: number
  allowedTargets: `0x${string}`[]
  allowedSelectors: `0x${string}`[] // 4-byte function selectors e.g. 0xa9059cbb
  maxValuePerTxWei: bigint
  maxTotalValueWei: bigint
  spentValueWei: bigint
  expiresAt: number // unix seconds
  revoked: boolean
}

export type TierThresholds = {
  tier1MaxWei: bigint // <= this and matching an active AgentSessionPolicy -> Tier 1
  tier2MaxWei: bigint // <= this -> Tier 2 (Human Passkey / Wallet)
  // > tier2MaxWei -> Tier 3 (Tardi Cold QR / Multisig)
}

export type ProposedOperation = {
  chainId: number
  to: `0x${string}`
  valueWei: bigint
  data?: `0x${string}`
  isReadOnly?: boolean
  isAdminOrKeyRotation?: boolean
}

export type PolicyDecision = {
  tier: ApprovalTier
  allowedForAgent: boolean
  reason: string
}

export function extractSelector(data?: `0x${string}`): `0x${string}` | undefined {
  if (!data || data.length < 10) return undefined
  return data.slice(0, 10).toLowerCase() as `0x${string}`
}

/** Evaluates which approval tier is required and whether an AI agent session key may execute it. */
export function evaluateOperationPolicy(
  op: ProposedOperation,
  thresholds: TierThresholds,
  session?: AgentSessionPolicy,
  nowSec = Math.floor(Date.now() / 1000),
): PolicyDecision {
  if (op.isReadOnly) {
    return { tier: 0, allowedForAgent: true, reason: 'Read-only operation allowed via RAM session' }
  }
  // Policy section 2.2: sensitive admin/key-rotation actions ALWAYS require human/hardware approval
  if (op.isAdminOrKeyRotation) {
    return { tier: 2, allowedForAgent: false, reason: 'Admin or key-rotation action requires explicit human/passkey approval' }
  }
  if (op.valueWei > thresholds.tier2MaxWei) {
    return { tier: 3, allowedForAgent: false, reason: 'Value exceeds Tier-2 cap; requires Tardi cold QR or Multisig approval' }
  }
  if (op.valueWei > thresholds.tier1MaxWei) {
    return { tier: 2, allowedForAgent: false, reason: 'Value exceeds Tier-1 micro cap; requires Human Passkey approval' }
  }

  // Value is within Tier-1 micro limit: verify scoped AI session key if provided
  if (!session) {
    return { tier: 2, allowedForAgent: false, reason: 'No active AI session key; escalating to Human approval' }
  }
  if (session.revoked) {
    return { tier: 2, allowedForAgent: false, reason: 'AI session key has been revoked (kill-switch active)' }
  }
  if (nowSec >= session.expiresAt) {
    return { tier: 2, allowedForAgent: false, reason: 'AI session key expired' }
  }
  if (session.chainId !== op.chainId) {
    return { tier: 2, allowedForAgent: false, reason: 'Chain ID not authorized by AI session key' }
  }
  const targetOk = session.allowedTargets.some((t) => t.toLowerCase() === op.to.toLowerCase())
  if (!targetOk) {
    return { tier: 2, allowedForAgent: false, reason: 'Target contract not in AI session allowlist' }
  }
  const sel = extractSelector(op.data)
  if (sel) {
    const selOk = session.allowedSelectors.some((s) => s.toLowerCase() === sel)
    if (!selOk) {
      return { tier: 2, allowedForAgent: false, reason: `Function selector ${sel} not in AI session allowlist` }
    }
  }
  if (op.valueWei > session.maxValuePerTxWei) {
    return { tier: 2, allowedForAgent: false, reason: 'Exceeds AI session per-tx spend cap' }
  }
  if (session.spentValueWei + op.valueWei > session.maxTotalValueWei) {
    return { tier: 2, allowedForAgent: false, reason: 'Exceeds AI session cumulative spend cap' }
  }

  return { tier: 1, allowedForAgent: true, reason: `Authorized under scoped AI session (${session.agentLabel})` }
}

/** Instant kill-switch for an AI agent session key. */
export function revokeAgentSession(session: AgentSessionPolicy): AgentSessionPolicy {
  return { ...session, revoked: true }
}
