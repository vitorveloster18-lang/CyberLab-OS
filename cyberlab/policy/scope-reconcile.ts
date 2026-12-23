/**
 * Reconciliação de estado de escopo (R1 do cruzamento de 22/12/2026).
 *
 * Fonte única de verdade: o arquivo que o scope guard lê
 * (.cyberlab/scope.json). Documentos de memória (user.md, sessao-atual)
 * são derivados — quando afirmam o contrário do arquivo, isto avisa em
 * vez de deixar a divergência silenciosa. Não altera nada: só reporta.
 */

export interface ScopeFileState {
  /** scope.json existe e foi lido. */
  present: boolean
  allowExternalTargets: boolean | null
  /** Rótulo do escopo ativo, se houver (ex.: nome do projeto). */
  label: string | null
}

export interface ScopeReconciliation {
  consistent: boolean
  warnings: string[]
  /** Resumo de uma linha, sem ambiguidade, para status/log. */
  statusLine: string
}

const CLAIMS_INACTIVE = [
  /scope\.json\s+ausente/i,
  /allowExternal\w*\s*[:=]?\s*false/i,
  /NAO ATIVO AINDA/i,
  /escopo\s+(inativo|ausente|desligado)/i,
]
const CLAIMS_ACTIVE = [/allowExternal\w*\s*[:=]?\s*true/i, /escopo\s+ativo/i]

export function reconcileScopeState(scope: ScopeFileState, memoryTexts: readonly string[]): ScopeReconciliation {
  const warnings: string[] = []
  const memory = memoryTexts.join("\n")
  const memorySaysInactive = CLAIMS_INACTIVE.some((re) => re.test(memory))
  const memorySaysActive = CLAIMS_ACTIVE.some((re) => re.test(memory))

  if (scope.present && scope.allowExternalTargets === true && memorySaysInactive) {
    warnings.push(
      "DIVERGÊNCIA: scope.json ativo com allowExternalTargets=true, mas a memória diz escopo ausente/inativo. " +
        "O guard obedece ao arquivo: tráfego externo ESTÁ permitido. Reconciliar antes de frente externa nova.",
    )
  }
  if ((!scope.present || scope.allowExternalTargets !== true) && memorySaysActive) {
    warnings.push(
      "DIVERGÊNCIA: memória diz escopo ativo, mas scope.json está ausente ou sem allowExternalTargets. " +
        "O guard vai recusar alvo externo; trabalho autorizado pode travar sem explicação.",
    )
  }
  if (memorySaysActive && memorySaysInactive) {
    warnings.push("Memória se contradiz (afirma escopo ativo e inativo em lugares diferentes).")
  }

  const statusLine = scope.present
    ? `escopo: arquivo presente, allowExternalTargets=${scope.allowExternalTargets ?? "indefinido"}` +
      (scope.label ? `, rótulo=${scope.label}` : "")
    : "escopo: scope.json ausente (guard recusa alvo externo)"

  return { consistent: warnings.length === 0, warnings, statusLine }
}
