import { spawnSync } from "node:child_process"
import { accessSync, constants, lstatSync } from "node:fs"
import path from "node:path"

/**
 * Inventário vivo do arsenal (P2 do cruzamento de 22/12/2026).
 *
 * Detecta presença/versão de uma lista curada de ferramentas no PATH do
 * operador. NÃO dispara scan nem tráfego contra alvo: só `which`-equivalente
 * e `--version`/`-version`/`version` com timeout curto. O catálogo gerado é
 * a fonte que tool-specialist e docs consomem — documento gerado não
 * desatualiza em silêncio como o draft estático de 04/12.
 *
 * Presença ≠ capacidade exercitada: `present: true` só diz que o binário
 * existe e responde. Capacidade só conta com skill ligada + registro de uso.
 */

export interface CuratedTool {
  name: string
  category: string
  /** Argumento de versão; null = não tentar (GUI ou interativo). */
  versionArg: string | null
}

export interface ToolStatus extends CuratedTool {
  present: boolean
  /** Caminho resolvido no PATH, quando presente. */
  path: string | null
  /** Primeira linha da saída de versão, quando obtida. */
  version: string | null
  /** Symlink quebrado ou sem permissão de execução. */
  broken: boolean
  note: string | null
}

export interface ToolCatalog {
  generatedAt: string
  tools: ToolStatus[]
  summary: { total: number; present: number; missing: number; broken: number }
}

const v = (name: string, category: string, versionArg: string | null = "--version"): CuratedTool => ({
  name,
  category,
  versionArg,
})

/** Lista curada a partir do inventário do orquestrador de 22/12/2026. */
export const CURATED_TOOLS: readonly CuratedTool[] = [
  // recon / rede / web
  v("nmap", "recon", "--version"), v("masscan", "recon", "--version"), v("nuclei", "web", "-version"),
  v("ffuf", "web", "-V"), v("subfinder", "recon", "-version"), v("httpx", "recon", "-version"),
  v("amass", "recon", "-version"), v("dnsx", "recon", "-version"), v("katana", "web", "-version"),
  v("gobuster", "web", "version"), v("feroxbuster", "web", "--version"), v("dirsearch", "web", "--version"),
  v("nikto", "web", "-Version"), v("sqlmap", "web", "--version"), v("testssl.sh", "web", "--version"),
  v("gau", "passive", "--version"), v("waybackurls", "passive", null), v("waymore", "passive", "--version"),
  v("asnmap", "passive", "-version"), v("alterx", "passive", "-version"), v("gospider", "passive", "--version"),
  v("hakrawler", "passive", null), v("tlsx", "recon", "-version"), v("cdncheck", "recon", "-version"),
  v("interactsh-client", "web", "-version"), v("gitleaks", "secrets", "version"), v("trufflehog", "secrets", "--version"),
  // AD / Windows
  v("impacket-secretsdump", "ad", null), v("certipy", "ad", "--version"), v("bloodyAD", "ad", "--version"),
  v("pywhisker", "ad", "--help"), v("nxc", "ad", "--version"), v("evil-winrm", "ad", "--version"),
  v("kerbrute", "ad", "version"), v("mitm6", "ad", "--help"), v("responder", "ad", null),
  v("bloodhound-ce", "ad", null), v("neo4j", "ad", "--version"),
  // exploração / senhas
  v("msfconsole", "exploit", null), v("msfvenom", "exploit", "--version"), v("searchsploit", "exploit", null),
  v("hydra", "password", null), v("john", "password", null), v("hashcat", "password", "--version"),
  v("medusa", "password", null), v("patator", "password", null),
  // cloud / containers
  v("aws", "cloud", "--version"), v("gcloud", "cloud", "--version"), v("az", "cloud", "--version"),
  v("scout", "cloud", "--version"), v("kubectl", "cloud", "version --client"), v("trivy", "cloud", "--version"),
  v("docker", "cloud", "--version"), v("pacu", "cloud", null),
  // mobile / RE / forense
  v("jadx", "mobile", "--version"), v("apktool", "mobile", "--version"), v("adb", "mobile", "version"),
  v("frida", "mobile", "--version"), v("objection", "mobile", "version"), v("ghidra", "re", null),
  v("radare2", "re", "-v"), v("rizin", "re", "-v"), v("gdb", "re", "--version"), v("binwalk", "forensics", "--version"),
  v("tshark", "forensics", "--version"), v("tcpdump", "forensics", "--version"), v("vol", "forensics", "--version"),
  v("yara", "forensics", "--version"), v("exiftool", "forensics", "-ver"), v("strace", "re", "--version"),
  v("ltrace", "re", "--version"),
  // código / base
  v("semgrep", "code", "--version"), v("bandit", "code", "--version"), v("jq", "base", "--version"),
  v("python3", "base", "--version"), v("bun", "base", "--version"), v("git", "base", "--version"),
  v("curl", "base", "--version"), v("dig", "base", "-v"), v("openssl", "base", "version"),
  v("tmux", "base", "-V"),
]

export interface DetectOptions {
  /** PATH a varrer; padrão process.env.PATH. */
  pathEnv?: string
  /** Timeout por chamada de versão (ms). Padrão 2000. */
  versionTimeoutMs?: number
  /** Injetável para teste: resolve nome → caminho ou null. */
  resolve?: (name: string, dirs: string[]) => string | null
  /** Injetável para teste: roda versão e devolve primeira linha ou null. */
  runVersion?: (tool: CuratedTool, binPath: string, timeoutMs: number) => string | null
}

function defaultResolve(name: string, dirs: string[]): string | null {
  for (const dir of dirs) {
    if (!dir) continue
    const candidate = path.join(dir, name)
    try {
      lstatSync(candidate)
      return candidate
    } catch {
      // segue procurando
    }
  }
  return null
}

function defaultRunVersion(tool: CuratedTool, binPath: string, timeoutMs: number): string | null {
  if (!tool.versionArg) return null
  const result = spawnSync(binPath, tool.versionArg.split(" "), {
    timeout: timeoutMs,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  })
  const out = `${result.stdout ?? ""}\n${result.stderr ?? ""}`.trim()
  return out ? (out.split(/\r?\n/)[0]?.slice(0, 160) ?? null) : null
}

export function detectTools(options: DetectOptions = {}): ToolCatalog {
  const dirs = (options.pathEnv ?? process.env.PATH ?? "").split(path.delimiter)
  const timeoutMs = options.versionTimeoutMs ?? 2000
  const resolve = options.resolve ?? defaultResolve
  const runVersion = options.runVersion ?? defaultRunVersion

  const tools = CURATED_TOOLS.map((tool): ToolStatus => {
    const binPath = resolve(tool.name, dirs)
    if (!binPath) {
      return { ...tool, present: false, path: null, version: null, broken: false, note: "ausente no PATH" }
    }
    let broken = false
    let note: string | null = null
    try {
      lstatSync(binPath)
      try {
        accessSync(binPath, constants.X_OK)
      } catch {
        broken = true
        note = "presente mas sem execução (symlink quebrado ou permissão)"
      }
    } catch {
      // Caminho resolvido mas inexistente no fs (resolve injetado em teste):
      // não marca quebrado sem evidência.
    }
    const version = broken ? null : runVersion(tool, binPath, timeoutMs)
    return { ...tool, present: true, path: binPath, version, broken, note }
  })

  return {
    generatedAt: new Date().toISOString(),
    tools,
    summary: {
      total: tools.length,
      present: tools.filter((t) => t.present && !t.broken).length,
      missing: tools.filter((t) => !t.present).length,
      broken: tools.filter((t) => t.broken).length,
    },
  }
}

/** Resumo compacto para o agente/docs — derivado, não substitui o JSON. */
export function catalogSummary(catalog: ToolCatalog): string {
  const byCategory = new Map<string, string[]>()
  for (const tool of catalog.tools) {
    if (!tool.present) continue
    const list = byCategory.get(tool.category) ?? []
    list.push(tool.broken ? `${tool.name} (QUEBRADO)` : tool.name)
    byCategory.set(tool.category, list)
  }
  const lines = [
    `Catálogo vivo ${catalog.generatedAt}: ${catalog.summary.present}/${catalog.summary.total} presentes, ` +
      `${catalog.summary.missing} ausentes, ${catalog.summary.broken} quebrados. Presença ≠ capacidade exercitada.`,
  ]
  for (const [category, names] of [...byCategory.entries()].sort()) {
    lines.push(`- ${category}: ${names.join(", ")}`)
  }
  return lines.join("\n")
}
