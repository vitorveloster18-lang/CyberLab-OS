/**
 * Manifesto/validador de skills com marca de estado (P1 do cruzamento).
 *
 * As 84 skills locais do Kali entram no repo em lotes, cada uma marcada:
 *  - "rascunho": versionada para não se perder, nunca exercitada;
 *  - "revisada": leitura crítica feita, ainda sem tarefa registrada;
 *  - "validada": exercitada em tarefa/lab com registro.
 *
 * Skill é orientação, nunca autoridade: `grantsExecutionPrivileges` é
 * sempre false e o validador recusa qualquer manifesto que tente o
 * contrário. Skill em rascunho não pode ser citada como capacidade.
 */

export type SkillState = "rascunho" | "revisada" | "validada"

export interface SkillManifestEntry {
  id: string
  /** Caminho relativo da skill no repo (ex.: .opencode/skills/hunt-idor). */
  path: string
  state: SkillState
  /** Lote temático de versionamento (hunt-web, hunt-auth, cloud, ad...). */
  batch: string
  /** Obrigatório quando state = "validada": onde foi exercitada. */
  exercisedIn?: string
  readonly grantsExecutionPrivileges: false
}

export interface SkillManifest {
  generatedAt: string
  skills: SkillManifestEntry[]
}

export interface ManifestValidation {
  valid: boolean
  errors: string[]
  counts: Record<SkillState, number>
}

const STATES: readonly SkillState[] = ["rascunho", "revisada", "validada"]

export function validateSkillManifest(manifest: SkillManifest): ManifestValidation {
  const errors: string[] = []
  const counts: Record<SkillState, number> = { rascunho: 0, revisada: 0, validada: 0 }
  const seen = new Set<string>()

  for (const skill of manifest.skills) {
    if (!skill.id.trim()) errors.push("skill sem id")
    if (seen.has(skill.id)) errors.push(`id duplicado: ${skill.id}`)
    seen.add(skill.id)
    if (!STATES.includes(skill.state)) {
      errors.push(`${skill.id}: estado inválido "${skill.state}"`)
      continue
    }
    counts[skill.state]++
    if ((skill as { grantsExecutionPrivileges: unknown }).grantsExecutionPrivileges !== false) {
      errors.push(`${skill.id}: grantsExecutionPrivileges deve ser false`)
    }
    if (skill.state === "validada" && !skill.exercisedIn?.trim()) {
      errors.push(`${skill.id}: validada sem exercisedIn (onde foi exercitada)`)
    }
    if (!skill.path.trim() || skill.path.includes("..")) {
      errors.push(`${skill.id}: path inválido`)
    }
  }
  return { valid: errors.length === 0, errors, counts }
}

/** Só skill validada pode ser citada como capacidade; o resto é orientação. */
export function citableAsCapability(entry: SkillManifestEntry): boolean {
  return entry.state === "validada"
}
