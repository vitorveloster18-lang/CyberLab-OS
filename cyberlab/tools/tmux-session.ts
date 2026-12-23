import { spawnSync } from "node:child_process"

/**
 * Sessões tmux interativas sob guarda (P4 / absorção Decepticon nº 1).
 *
 * Destrava ferramenta interativa (msfconsole, evil-winrm, shells) sem
 * chamada efêmera que trava esperando prompt. Travas, na ordem:
 *  1. comando só é enviado após `guard(command)` aprovar — o chamador liga
 *     aqui o mesmo scope guard de `cyberlab/guard/native-run.ts`
 *     (ScopeController.verifyTargets). Sem guard aprovado, nada é digitado.
 *  2. sessão nomeada e única por investigação; fechamento registrado.
 *  3. leitura com timeout e detecção de prompt; input às cegas é proibido:
 *     se o prompt não aparecer, devolve estado em vez de digitar de novo.
 *  4. transcrição devolvida ao chamador para custódia como evidência.
 *
 * Módulo isolado de propósito: a ligação ao dispatcher/CLI fica para a
 * rodada em que der para executar a suíte no Kali (ver docs/TMUX_SESSOES.md).
 */

export interface TmuxRunner {
  run(args: string[]): { status: number | null; stdout: string; stderr: string }
}

export const systemTmuxRunner: TmuxRunner = {
  run(args) {
    const result = spawnSync("tmux", args, { encoding: "utf8", timeout: 10_000 })
    return { status: result.status, stdout: result.stdout ?? "", stderr: result.stderr ?? "" }
  },
}

export interface GuardVerdict {
  allowed: boolean
  reason: string | null
}

export interface TmuxSessionOptions {
  /** Nome da sessão; prefixado com cyberlab- e sanitizado. */
  name: string
  runner?: TmuxRunner
  /** Scope guard obrigatório: sem ele, a sessão recusa qualquer comando. */
  guard: (command: string) => GuardVerdict
  /** Regex de prompt esperado; padrão cobre shells e msfconsole. */
  promptPattern?: RegExp
  /** Espera máxima por prompt (ms). Padrão 30s. */
  promptTimeoutMs?: number
  /** Intervalo de polling do pane (ms). Padrão 500. */
  pollMs?: number
  sleep?: (ms: number) => Promise<void>
}

export interface SendResult {
  sent: boolean
  blockedReason: string | null
  promptSeen: boolean
  transcript: string
}

const DEFAULT_PROMPT = /(^|\n)[^\n]*(\$|#|>|msf\d*\s*(?:exploit|auxiliary|post)?(?:\([^)]*\))?\s*>)\s*$/

export class GuardedTmuxSession {
  readonly sessionName: string
  private readonly runner: TmuxRunner
  private readonly guard: (command: string) => GuardVerdict
  private readonly promptPattern: RegExp
  private readonly promptTimeoutMs: number
  private readonly pollMs: number
  private readonly sleep: (ms: number) => Promise<void>
  private opened = false
  private closed = false
  readonly log: { at: string; event: string; detail: string }[] = []

  constructor(options: TmuxSessionOptions) {
    const safe = options.name.replace(/[^a-zA-Z0-9_-]/g, "-").slice(0, 48)
    if (!safe) throw new Error("nome de sessão tmux vazio após sanitização")
    this.sessionName = `cyberlab-${safe}`
    this.runner = options.runner ?? systemTmuxRunner
    this.guard = options.guard
    this.promptPattern = options.promptPattern ?? DEFAULT_PROMPT
    this.promptTimeoutMs = options.promptTimeoutMs ?? 30_000
    this.pollMs = options.pollMs ?? 500
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)))
  }

  private record(event: string, detail: string): void {
    this.log.push({ at: new Date().toISOString(), event, detail })
  }

  open(): void {
    if (this.opened) return
    const result = this.runner.run(["new-session", "-d", "-s", this.sessionName])
    if (result.status !== 0) {
      throw new Error(`tmux new-session falhou: ${result.stderr.trim() || result.status}`)
    }
    this.opened = true
    this.record("open", this.sessionName)
  }

  capture(): string {
    const result = this.runner.run(["capture-pane", "-p", "-t", this.sessionName, "-S", "-200"])
    return result.stdout
  }

  async waitForPrompt(): Promise<{ promptSeen: boolean; transcript: string }> {
    const deadline = Date.now() + this.promptTimeoutMs
    let transcript = this.capture()
    while (!this.promptPattern.test(transcript) && Date.now() < deadline) {
      await this.sleep(this.pollMs)
      transcript = this.capture()
    }
    return { promptSeen: this.promptPattern.test(transcript), transcript }
  }

  async send(command: string): Promise<SendResult> {
    if (this.closed) throw new Error("sessão já fechada")
    this.open()
    const verdict = this.guard(command)
    if (!verdict.allowed) {
      this.record("blocked", `${command} :: ${verdict.reason ?? "sem motivo"}`)
      return { sent: false, blockedReason: verdict.reason, promptSeen: false, transcript: this.capture() }
    }
    const before = await this.waitForPrompt()
    if (!before.promptSeen) {
      // Input às cegas é proibido: devolve estado, não digita.
      this.record("no-prompt", command)
      return { sent: false, blockedReason: "prompt não detectado; nada digitado", promptSeen: false, transcript: before.transcript }
    }
    this.runner.run(["send-keys", "-t", this.sessionName, command, "Enter"])
    this.record("send", command)
    const after = await this.waitForPrompt()
    return { sent: true, blockedReason: null, promptSeen: after.promptSeen, transcript: after.transcript }
  }

  close(): { transcript: string } {
    const transcript = this.opened ? this.capture() : ""
    if (this.opened && !this.closed) {
      this.runner.run(["kill-session", "-t", this.sessionName])
      this.record("close", this.sessionName)
    }
    this.closed = true
    return { transcript }
  }
}
