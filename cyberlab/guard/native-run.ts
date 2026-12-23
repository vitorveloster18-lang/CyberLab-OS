import { spawnSync } from "node:child_process"
import { randomUUID } from "node:crypto"
import { readFileSync, statSync } from "node:fs"
import net from "node:net"
import path from "node:path"

import type { EvidenceDraft } from "../contracts/evidence.js"
import { redactSensitiveContent } from "../evidence/provenance.js"
import type { EvidenceStore } from "../evidence/store.js"
import type { ExtractedTargets, ScopeController } from "../policy/scope.js"

/**
 * Execução nativa com governança — o núcleo do CyberLab quando ele roda
 * DENTRO do Kali, em vez de dirigir o Kali de fora.
 *
 * MOTIVAÇÃO: a arquitetura antiga empacotava 48 ferramentas e as executava
 * através de uma ponte (`wsl.exe -d <distro> -- bin args`). Isso obrigava a
 * traduzir caminhos, montar argv e detectar binários em dois sistemas
 * operacionais — e ainda assim não entregava kernel real.
 *
 * Com o CyberLab rodando dentro do Kali, essa ponte simplesmente desaparece:
 * a ferramenta é executada direto, como se você tivesse digitado no terminal.
 * O que o CyberLab passa a fazer é só aquilo que NÃO dá para obter rodando o
 * comando cru:
 *
 *   1. checar o escopo ANTES de executar (e recusar se estiver fora)
 *   2. redigir segredos do stdout/stderr
 *   3. gravar a evidência com SHA-256 e cadeia de custódia
 *
 * Os três dependem de haver um ponto por onde o comando passe. Sem este
 * wrapper, "manter o scope guard" seria decorativo: o código continuaria
 * existindo, mas nunca seria chamado.
 *
 * Só depende de `node:child_process` + os três módulos acima, para poder ser
 * importado por um CLI mínimo sem puxar Effect nem o arsenal.
 */

export interface GuardedRunOptions {
  projectId: string
  /** `argv[0]` é o binário; o resto são os argumentos. Nunca passe o `--` aqui. */
  argv: readonly string[]
  cwd?: string
  scope: ScopeController
  store: EvidenceStore
  /** Quem está executando, para a cadeia de custódia. */
  actor?: string
  /** Identificador do executor (ex.: "kali-vm", "wsl-kali"). */
  executorId?: string
  /** Timeout em ms. Padrão: 30 min. Sem timeout, um scan travaria o terminal. */
  timeoutMs?: number
  /** Rótulo legível da ferramenta, para o título da evidência. */
  label?: string
  /** Ambiente do processo filho. Padrão: herdado de `process.env`. */
  env?: NodeJS.ProcessEnv
}

export interface GuardedRunResult {
  /** `true` quando o escopo recusou — nesse caso NADA foi executado. */
  blocked: boolean
  blockReason: string | null
  command: string
  exitCode: number | null
  /** stdout já redigido. Seguro para exibir, logar e compartilhar. */
  stdout: string
  /** stderr já redigido. */
  stderr: string
  redacted: boolean
  evidenceId: string | null
  durationMs: number
  timedOut: boolean
}

/** Falha de uso, não de execução: argv vazio, etc. */
export class GuardedRunUsageError extends Error {}

/**
 * Extrai alvos de rede de um argv cru.
 *
 * EXISTE POR UM MOTIVO ESPECÍFICO: `extractTargetsFromInput` só entende objeto
 * estruturado (campos `target`, `url`, `host`...) e devolve VAZIO para qualquer
 * coisa que não seja objeto — inclusive uma string de comando. Passar a linha
 * de comando direto para ela faria o escopo não ver alvo nenhum e liberar tudo,
 * que é exatamente a falha silenciosa que este wrapper existe para evitar.
 *
 * Cuidados tomados:
 * - argumentos começando com `-` são ignorados (flags como `-sV` não são alvos)
 * - IPv4 exige 4 octetos válidos, então `1.2.3` (número de versão) não casa
 * - domínio exige ponto e TLD alfabético, então `wordlist.txt` não casa
 */
/** Binários que falam com a rede: sem alvo verificável, não podem rodar. */
const NETWORK_TOOLS = new Set([
  "nmap",
  "masscan",
  "nuclei",
  "naabu",
  "httpx",
  "ffuf",
  "feroxbuster",
  "gobuster",
  "dirb",
  "dirsearch",
  "nikto",
  "sqlmap",
  "curl",
  "wget",
  "dig",
  "host",
  "nslookup",
  "whois",
  "ping",
  "nc",
  "ncat",
  "netcat",
  "ssh",
  "scp",
  "sftp",
  "smbclient",
  "smbmap",
  "crackmapexec",
  "nxc",
  "hydra",
  "medusa",
  "wpscan",
  "subfinder",
  "amass",
  "dnsx",
  "katana",
  "zap",
  "zaproxy",
  "socat",
  "wfuzz",
  "dalfox",
  "msfconsole",
  "impacket-secretsdump",
  "arjun",
  "evil-winrm",
  "whatweb",
  "sslscan",
  "sslyze",
  "testssl.sh",
  "tlsx",
  "cdncheck",
  "asnmap",
  "interactsh-client",
  "gau",
  "waybackurls",
  "waymore",
  "gospider",
  "hakrawler",
  "dnsrecon",
  "dnsenum",
  "fierce",
  "theharvester",
  "recon-ng",
  "spiderfoot",
  "dnsmap",
  "responder",
  "mitm6",
  "patator",
  "certipy",
])

/** Famílias de binários de rede reconhecidas por prefixo (ex.: impacket-*). */
const NETWORK_TOOL_PREFIXES = ["impacket-"]

/**
 * Allowlist de binários locais conhecidos (não falam com a rede por si).
 *
 * A política é fail-closed: qualquer binário fora de NETWORK_TOOLS e fora
 * desta allowlist é recusado antes do spawn, em vez de liberado por omissão.
 */
const LOCAL_TOOLS = new Set([
  "echo",
  "printf",
  "cat",
  "ls",
  "pwd",
  "whoami",
  "id",
  "uname",
  "date",
  "which",
  "true",
  "false",
  "test",
  "[",
  "]",
  "exit",
  "cd",
  "return",
  "shift",
  "set",
  "unset",
  "head",
  "tail",
  "wc",
  "sort",
  "uniq",
  "cut",
  "tr",
  "grep",
  "egrep",
  "fgrep",
  "sed",
  "tee",
  "sha256sum",
  "sha1sum",
  "md5sum",
  "base64",
  "xxd",
  "hexdump",
  "strings",
  "file",
  "stat",
  "readlink",
  "realpath",
  "dirname",
  "basename",
  "diff",
  "cmp",
  "sleep",
  "seq",
  "yes",
  "cp",
  "mv",
  "rm",
  "mkdir",
  "rmdir",
  "touch",
  "chmod",
  "ln",
  "gzip",
  "gunzip",
  "unzip",
  "zip",
  "jq",
  "yq",
  "semgrep",
  "bandit",
  "gitleaks",
  "trufflehog",
  "jadx",
  "apktool",
  "exiftool",
  "binwalk",
  "yara",
])

/** Invólucros que precedem o binário real (`sudo nmap ...`). */
const WRAPPER_COMMANDS = new Set([
  "sudo",
  "doas",
  "env",
  "nice",
  "ionice",
  "timeout",
  "time",
  "command",
  "stdbuf",
  "busybox",
  "nohup",
  "setsid",
])

/** Opções de invólucros que consomem o argumento seguinte. */
const WRAPPER_OPTIONS_WITH_VALUE: Record<string, readonly string[]> = {
  sudo: ["-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from", "-r", "--role", "-t", "--type", "-U", "--other-user", "-T", "--command-timeout", "-R", "--chroot"],
  doas: ["-u", "-C"],
  env: ["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
  nice: ["-n", "--adjustment"],
  ionice: ["-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"],
  timeout: ["-s", "--signal", "-k", "--kill-after"],
  time: ["-o", "--output", "-f", "--format"],
  stdbuf: ["-i", "--input", "-o", "--output", "-e", "--error"],
}

/** Intérpretes de shell que recebem o comando real em `-c`/`/c`/`-Command`. */
const SHELL_WRAPPERS = new Set([
  "sh",
  "bash",
  "dash",
  "zsh",
  "ksh",
  "fish",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
])

/** Runtimes que executam scripts/código (não são allowlist local livre). */
const RUNTIME_INTERPRETERS = new Set([
  "python",
  "python2",
  "python3",
  "node",
  "nodejs",
  "bun",
  "deno",
  "ruby",
  "perl",
  "php",
])


/** Flags que apontam para um arquivo cujo conteúdo são alvos, por ferramenta. */
const TARGET_LIST_FLAGS: Record<string, readonly string[]> = {
  nmap: ["-iL", "--input-file"],
  masscan: ["-iL", "--includefile"],
  nuclei: ["-l", "-list", "--list"],
  httpx: ["-l", "-list", "--list"],
  sqlmap: ["-r", "--request-file"],
}

/** Flags que não geram tráfego de rede: pedir ajuda/versão não precisa de alvo. */
const INFORMATIONAL_FLAGS = new Set(["-h", "--help", "-help", "--version", "-version", "-V"])

const MAX_TARGET_LIST_BYTES = 4 * 1024 * 1024
const MAX_TARGET_LIST_LINES = 5000

const ipv4Source = "(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)"
const cidrRe = new RegExp(`^(${ipv4Source})/(\\d{1,2})$`)
const cidr6Re = /^(.+)\/(\d{1,3})$/
const hostPortRe = new RegExp(`^(${ipv4Source}):(\\d{1,5})$`)
const genericHostPortRe = /^([^:/]+):(\d{1,5})$/
const urlRe = /^[a-z][a-z0-9+.-]*:\/\//i
const domainRe = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i
const FILE_LIKE_RE =
  /\.(txt|json|ya?ml|xml|csv|md|log|conf|cfg|ini|sh|bash|py|js|mjs|cjs|ts|tsx|jsx|exe|dll|bin|tar|tgz|gz|bz2|xz|zip|7z|rar|pdf|png|jpe?g|gif|svg|html?|css|bak|old|tmp|lock|toml|sql|db|sqlite|key|pem|crt|cer|der|p12|pfx|pcap|cap|lst|list|wordlist|gz|iso|img|ova|vdi|qcow2|deb|rpm|apk|jar|war|so|o|a|class|go|rs|c|h|cpp|hpp|rb|pl|php|lua|swift|kt|java|scala|clj|ex|exs|erl|beam)$/i

export interface TargetInspection extends ExtractedTargets {
  /** Arquivos de lista citados no comando que não puderam ser lidos. */
  unresolvedTargetSources?: string[]
}

export function extractTargetsFromArgv(argv: readonly string[]): TargetInspection {
  const found = new Set<string>()
  const unresolved: string[] = []
  const cwd = process.cwd()

  inspectCommand(argv, found, unresolved, cwd, 0)

  return {
    networkTargets: [...found],
    workspacePaths: [],
    ...(unresolved.length > 0 ? { unresolvedTargetSources: [...new Set(unresolved)] } : {}),
  }
}

/** Nome do binário efetivo, ignorando invólucros como `sudo`/`timeout`. */
export function detectTool(argv: readonly string[]): string | undefined {
  return detectNetworkTool(argv, 0)
}

function isNetworkToolName(name: string): boolean {
  return NETWORK_TOOLS.has(name) || NETWORK_TOOL_PREFIXES.some((prefix) => name.startsWith(prefix))
}

interface EffectiveCommand {
  binary: string
  args: string[]
}

function resolveEffectiveCommand(argv: readonly string[]): EffectiveCommand | undefined {
  let index = 0
  for (let depth = 0; depth < 8; depth++) {
    const token = stripQuotes(argv[index] ?? "").trim()
    if (!token) return undefined
    const binary = basenameOf(token)
    if (!WRAPPER_COMMANDS.has(binary)) {
      return { binary, args: argv.slice(index + 1) }
    }
    const next = nextWrapperIndex(binary, argv, index + 1)
    if (next === undefined || next >= argv.length) return undefined
    index = next
  }
  return undefined
}

function nextWrapperIndex(binary: string, argv: readonly string[], start: number): number | undefined {
  if (binary === "env") return skipEnv(argv, start)
  if (binary === "timeout") return skipTimeout(argv, start)
  return skipWrapperOptions(binary, argv, start)
}

function skipWrapperOptions(binary: string, argv: readonly string[], start: number): number | undefined {
  const valueFlags = WRAPPER_OPTIONS_WITH_VALUE[binary] ?? []
  let index = start
  while (index < argv.length) {
    const token = stripQuotes(argv[index] ?? "").trim()
    if (token === "--") return index + 1
    if (!token.startsWith("-")) return index
    if (token.includes("=")) {
      index++
      continue
    }
    if (valueFlags.includes(token)) {
      index += 2
      continue
    }
    index++
  }
  return undefined
}

function skipEnv(argv: readonly string[], start: number): number | undefined {
  const valueFlags = WRAPPER_OPTIONS_WITH_VALUE.env ?? []
  let index = start
  while (index < argv.length) {
    const token = stripQuotes(argv[index] ?? "").trim()
    if (token === "--") return index + 1
    if (token.startsWith("-")) {
      if (token.includes("=")) {
        index++
        continue
      }
      if (valueFlags.includes(token)) {
        index += 2
        continue
      }
      index++
      continue
    }
    if (token.includes("=")) {
      index++
      continue
    }
    return index
  }
  return undefined
}

function skipTimeout(argv: readonly string[], start: number): number | undefined {
  const valueFlags = WRAPPER_OPTIONS_WITH_VALUE.timeout ?? []
  let index = start
  while (index < argv.length) {
    const token = stripQuotes(argv[index] ?? "").trim()
    if (token === "--") {
      index++
      break
    }
    if (!token.startsWith("-")) break
    if (token.includes("=") || !valueFlags.includes(token)) {
      index++
      continue
    }
    index += 2
  }
  if (index >= argv.length) return undefined
  // O primeiro token não-flag de `timeout` é a duração; o comando vem depois.
  return index + 1
}

function basenameOf(value: string): string {
  const clean = stripQuotes(value).replace(/\\/g, "/")
  return clean.slice(clean.lastIndexOf("/") + 1).toLowerCase()
}

function stripQuotes(value: string): string {
  return value.replace(/^["'`]+|["'`]+$/g, "")
}

/** Texto do payload de `sh -c`, `/bin/sh -c`, `bash -lc`, `cmd /c`, `powershell -Command`. */
function shellPayloadText(args: readonly string[]): string | undefined {
  for (let index = 0; index < args.length; index++) {
    const raw = stripQuotes(args[index] ?? "")
    const lowered = raw.toLowerCase()
    const isPayloadFlag =
      lowered === "-c" ||
      lowered === "/c" ||
      lowered === "-command" ||
      /^-[a-z]*c[a-z]*$/i.test(raw)
    if (!isPayloadFlag) continue
    const rest = args.slice(index + 1).join(" ").trim()
    if (rest) return rest
  }
  return undefined
}

/** Divide um payload de shell em comandos simples, respeitando aspas. */
function splitCommandSegments(payload: string): string[][] {
  const segments: string[][] = []
  let current: string[] = []
  let token = ""
  let quote: '"' | "'" | undefined
  const pushToken = () => {
    if (token.length > 0) {
      current.push(token)
      token = ""
    }
  }
  const pushSegment = () => {
    pushToken()
    if (current.length > 0) {
      segments.push(current)
      current = []
    }
  }

  for (let index = 0; index < payload.length; index++) {
    const ch = payload[index]!
    if (quote !== undefined) {
      if (ch === quote) {
        quote = undefined
        continue
      }
      if (ch === "\\" && quote === '"' && index + 1 < payload.length) {
        token += payload[++index]
        continue
      }
      token += ch
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      continue
    }
    if (ch === "\\" && index + 1 < payload.length) {
      token += payload[++index]
      continue
    }
    if (ch === ";" || ch === "\n" || ch === "\r" || ch === "|") {
      if (ch === "|" && payload[index + 1] === "|") index++
      pushSegment()
      continue
    }
    if (ch === "&" && payload[index + 1] === "&") {
      index++
      pushSegment()
      continue
    }
    if (/\s/.test(ch)) {
      pushToken()
      continue
    }
    token += ch
  }
  pushSegment()
  return segments
}

function detectNetworkTool(argv: readonly string[], depth: number): string | undefined {
  if (depth > 4) return undefined
  const effective = resolveEffectiveCommand(argv)
  if (effective === undefined) return undefined
  if (isNetworkToolName(effective.binary)) return effective.binary
  if (SHELL_WRAPPERS.has(effective.binary)) {
    const payload = shellPayloadText(effective.args)
    if (payload !== undefined) {
      for (const segment of splitCommandSegments(payload)) {
        const tool = detectNetworkTool(segment, depth + 1)
        if (tool !== undefined) return tool
      }
    }
  }
  return undefined
}

/** Inspeciona um comando (e payloads de shell) para extrair alvos de rede. */
function inspectCommand(
  argv: readonly string[],
  found: Set<string>,
  unresolved: string[],
  cwd: string,
  depth: number,
): void {
  if (depth > 4) {
    unresolved.push("profundidade máxima de interpretadores")
    return
  }

  const effective = resolveEffectiveCommand(argv)
  if (effective !== undefined && SHELL_WRAPPERS.has(effective.binary)) {
    const payload = shellPayloadText(effective.args)
    if (payload !== undefined) {
      for (const segment of splitCommandSegments(payload)) {
        inspectCommand(segment, found, unresolved, cwd, depth + 1)
      }
      return
    }
  }

  collectGenericTargets(argv.slice(1), found)
  if (effective === undefined) return
  if (isNetworkToolName(effective.binary)) {
    collectToolTargets(effective.binary, effective.args, found, unresolved, cwd)
  }
}

function collectGenericTargets(tokens: readonly string[], found: Set<string>): void {
  for (const raw of tokens) {
    const token = stripQuotes(raw)
    if (!token) continue
    const equalsAt = token.indexOf("=")
    if (token.startsWith("-") && equalsAt > 0) {
      addClassified(token.slice(equalsAt + 1), found)
      continue
    }
    const target = classifyToken(token)
    if (target !== undefined) found.add(target)
  }
}

function addClassified(raw: string, found: Set<string>): void {
  const target = classifyToken(raw)
  if (target !== undefined) found.add(target)
}

function collectToolTargets(
  tool: string,
  args: readonly string[],
  found: Set<string>,
  unresolved: string[],
  cwd: string,
): void {
  if (tool === "socat") {
    collectSocatTargets(args, found)
    return
  }
  if (tool === "wfuzz") {
    collectWfuzzTargets(args, found, unresolved, cwd)
    return
  }
  if (tool === "dalfox") {
    collectDalfoxTargets(args, found, unresolved, cwd)
    return
  }
  if (tool === "msfconsole") {
    collectMsfconsoleTargets(args, found, unresolved, cwd)
    return
  }
  if (tool.startsWith("impacket-")) {
    collectImpacketTargets(args, found)
  }
  collectTargetListFlags(tool, args, found, unresolved, cwd)
}

function collectTargetListFlags(
  tool: string,
  args: readonly string[],
  found: Set<string>,
  unresolved: string[],
  cwd: string,
): void {
  const listFlags = TARGET_LIST_FLAGS[tool] ?? []
  if (listFlags.length === 0) return
  for (let index = 0; index < args.length; index++) {
    const token = stripQuotes(args[index] ?? "")
    if (!token) continue
    const equalsAt = token.indexOf("=")
    const flagToken = equalsAt > 0 ? token.slice(0, equalsAt) : token
    const inlineValue = equalsAt > 0 ? token.slice(equalsAt + 1) : undefined
    if (!listFlags.includes(flagToken)) continue
    const reference = inlineValue ?? stripQuotes(args[index + 1] ?? "")
    if (inlineValue === undefined && reference) index++
    addTargetList(reference, cwd, found, unresolved, flagToken)
  }
}

function addTargetList(
  reference: string,
  cwd: string,
  found: Set<string>,
  unresolved: string[],
  label: string,
): void {
  if (!reference) {
    unresolved.push(label)
    return
  }
  const listed = readTargetList(reference, cwd)
  if (!listed.ok) unresolved.push(reference)
  for (const target of listed.targets) found.add(target)
}

function collectSocatTargets(args: readonly string[], found: Set<string>): void {
  for (const raw of args) {
    const token = stripQuotes(raw ?? "").trim()
    if (!token || token.startsWith("-")) continue
    const colon = token.indexOf(":")
    if (colon <= 0) continue
    const family = token.slice(0, colon).toUpperCase()
    const rest = (token.slice(colon + 1).split(",")[0] ?? "").trim()
    if (!rest) continue

    if (family === "PROXY" || family.startsWith("SOCKS")) {
      const parts = rest.split(":")
      if (parts.length >= 3) {
        addClassified(parts[0] ?? "", found)
        addClassified(parts[parts.length - 2] ?? "", found)
      }
      continue
    }

    if (/(LISTEN|RECV|SERVER)/.test(family)) continue
    if (!/^(TCP|UDP|UDPLITE|SCTP|DCCP|OPENSSL|SSL)/.test(family)) continue
    const host = socatHostFromAddress(rest)
    if (host !== undefined) addClassified(host, found)
  }
}

function socatHostFromAddress(rest: string): string | undefined {
  if (rest.startsWith("[")) {
    const bracketed = /^\[([^\]]+)\]/.exec(rest)
    return bracketed?.[1]
  }
  const parts = rest.split(":")
  if (parts.length < 2) return undefined
  const host = parts[0]?.trim()
  return host ? host : undefined
}

function collectWfuzzTargets(
  args: readonly string[],
  found: Set<string>,
  unresolved: string[],
  cwd: string,
): void {
  for (let index = 0; index < args.length; index++) {
    const token = stripQuotes(args[index] ?? "")
    let value: string | undefined
    let consumesNext = false
    if (token === "-z" || token === "--payload") {
      value = stripQuotes(args[index + 1] ?? "")
      consumesNext = true
    } else if (token.startsWith("--payload=")) {
      value = token.slice("--payload=".length)
    } else if (token.startsWith("-z=")) {
      value = token.slice(3)
    }
    if (value === undefined) continue
    if (consumesNext) index++
    const comma = value.indexOf(",")
    if (comma < 0) {
      if (value.toLowerCase() !== "file") continue
      unresolved.push(value)
      continue
    }
    const kind = value.slice(0, comma).toLowerCase()
    if (kind !== "file") continue
    const pathValue = value.slice(comma + 1).split(",")[0] ?? ""
    addTargetList(pathValue, cwd, found, unresolved, value)
  }
}

function collectDalfoxTargets(
  args: readonly string[],
  found: Set<string>,
  unresolved: string[],
  cwd: string,
): void {
  let fileModeAt = -1
  for (let index = 0; index < args.length; index++) {
    const token = stripQuotes(args[index] ?? "")
    const lower = token.toLowerCase()
    if (lower === "file") {
      fileModeAt = index
      continue
    }
    if (lower === "--input-type=file" || lower === "-i=file") {
      fileModeAt = index
      continue
    }
    if (
      (token === "-i" || token === "--input-type") &&
      stripQuotes(args[index + 1] ?? "").toLowerCase() === "file"
    ) {
      fileModeAt = index + 1
      index++
    }
  }
  if (fileModeAt < 0) return
  const tail = args.slice(fileModeAt + 1)
  const pathToken = tail
    .map((raw) => stripQuotes(raw ?? ""))
    .find((token) => token.length > 0 && !token.startsWith("-"))
  if (pathToken === undefined) {
    unresolved.push("file")
    return
  }
  addTargetList(pathToken, cwd, found, unresolved, "file")
}

function collectMsfconsoleTargets(
  args: readonly string[],
  found: Set<string>,
  unresolved: string[],
  cwd: string,
): void {
  for (let index = 0; index < args.length; index++) {
    const token = stripQuotes(args[index] ?? "")
    let command: string | undefined
    if (token === "-x" || token === "--execute-command") {
      command = stripQuotes(args[index + 1] ?? "")
      index++
    } else if (token.startsWith("--execute-command=")) {
      command = stripQuotes(token.slice("--execute-command=".length))
    } else if (token.startsWith("-x=")) {
      command = stripQuotes(token.slice(3))
    }
    if (command !== undefined) {
      extractMsfHostsFromText(command, found, unresolved, cwd)
      continue
    }

    let resource: string | undefined
    if (token === "-r" || token === "--resource") {
      resource = stripQuotes(args[index + 1] ?? "")
      index++
    } else if (token.startsWith("--resource=")) {
      resource = stripQuotes(token.slice("--resource=".length))
    } else if (token.startsWith("-r=")) {
      resource = stripQuotes(token.slice(3))
    }
    if (resource === undefined) continue
    if (!resource || resource === "-") {
      unresolved.push("-r")
      continue
    }
    const text = readTextFile(resource, cwd)
    if (text === undefined) {
      unresolved.push(resource)
      continue
    }
    extractMsfHostsFromText(text, found, unresolved, cwd)
  }
}

function extractMsfHostsFromText(
  text: string,
  found: Set<string>,
  unresolved: string[],
  cwd: string,
): void {
  for (const statement of text.split(/[\n\r;]+/)) {
    const normalized = statement.trim()
    if (!normalized) continue
    const match = /(?:^|\s)RHOSTS?(?:\s*=\s*|\s+)(.+)$/i.exec(normalized)
    if (!match) continue
    const rawValue = stripQuotes((match[1] ?? "").trim())
    for (const item of rawValue.split(/[\s,]+/)) {
      const value = stripQuotes(item)
      if (!value) continue
      if (value.toLowerCase().startsWith("file:")) {
        addTargetList(value.slice(5), cwd, found, unresolved, value)
        continue
      }
      addClassified(value, found)
    }
  }
}

function collectImpacketTargets(args: readonly string[], found: Set<string>): void {
  for (const raw of args) {
    const token = stripQuotes(raw ?? "").trim()
    if (!token || token.startsWith("-") || !token.includes("@")) continue
    const hostPart = token.slice(token.lastIndexOf("@") + 1)
    addClassified(hostPart, found)
  }
}

function classifyToken(raw: string): string | undefined {
  const candidate = stripQuotes(raw).trim()
  if (!candidate || candidate.startsWith("-")) return undefined

  if (urlRe.test(candidate)) return classifyHost(hostFromUrl(candidate))

  const ipv4Cidr = cidrRe.exec(candidate)
  if (ipv4Cidr) {
    const base = classifyHost(ipv4Cidr[1]!)
    return base !== undefined ? `${base}/${ipv4Cidr[2]}` : undefined
  }

  const anyCidr = cidr6Re.exec(candidate)
  if (anyCidr) {
    const base = classifyHost(anyCidr[1]!)
    const prefix = Number(anyCidr[2])
    if (base !== undefined && net.isIP(base) === 6 && prefix >= 0 && prefix <= 128) return `${base}/${prefix}`
    return undefined
  }

  const ipv4HostPort = hostPortRe.exec(candidate)
  if (ipv4HostPort) return classifyHost(ipv4HostPort[1]!)

  // IPv6 entre colchetes, com porta opcional: [2001:db8::1]:8443
  const bracketed = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(candidate)
  if (bracketed) return classifyHost(bracketed[1]!)

  const genericHostPort = genericHostPortRe.exec(candidate)
  if (genericHostPort) return classifyHost(genericHostPort[1]!)

  return classifyHost(candidate)
}

function hostFromUrl(value: string): string {
  try {
    return new URL(value.replace(/§[^§]*§/g, "marker")).hostname
  } catch {
    // URL malformada: parser manual, que não exige URL completa.
    const withoutScheme = value.replace(urlRe, "")
    const hostPart = withoutScheme.split(/[/?#]/)[0] ?? ""
    const at = hostPart.lastIndexOf("@")
    return at >= 0 ? hostPart.slice(at + 1) : hostPart
  }
}

function classifyHost(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined
  const host = stripQuotes(raw).replace(/^\[|\]$/g, "").replace(/\.$/, "").trim().toLowerCase()
  if (!host) return undefined

  // IPv6 literal (o escopo compara a forma canônica do `net`).
  if (net.isIP(host) === 6) return host

  // IPv4 em representação não canônica: decimal/hex inteiro ou octetos hex/octal.
  const normalized = normalizeIpv4Octets(host) ?? normalizeIpv4Literal(host)
  if (normalized !== undefined) return normalized
  if (net.isIP(host) === 4) return host

  if (host === "localhost") return host

  // Extensões de arquivo que parecem TLD. Sem isto, `wordlist.txt` viraria
  // alvo de rede e o comando seria bloqueado por engano.
  if (FILE_LIKE_RE.test(host)) return undefined

  return domainRe.test(host) ? host : undefined
}

/** `0xc0a80101` ou `3232235521` → `192.168.1.1`. */
function normalizeIpv4Literal(candidate: string): string | undefined {
  if (/^\d{1,10}$/.test(candidate)) return dottedFromNumber(Number(candidate))
  if (/^0x[0-9a-f]{1,8}$/i.test(candidate)) return dottedFromNumber(Number.parseInt(candidate.slice(2), 16))
  return undefined
}

function dottedFromNumber(value: number): string | undefined {
  // Abaixo de 0x1000000 são valores comuns (portas, timeouts), não endereços.
  if (!Number.isInteger(value) || value <= 0xffffff || value > 0xffffffff) return undefined
  return [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join(".")
}

/** `010.0.0.1`, `0x0a.0.0.1`, `10.0.0.1` → forma canônica. */
function normalizeIpv4Octets(candidate: string): string | undefined {
  const parts = candidate.split(".")
  if (parts.length !== 4) return undefined

  const octets: number[] = []
  for (const part of parts) {
    const octet = parseOctet(part)
    if (octet === undefined) return undefined
    octets.push(octet)
  }
  return octets.join(".")
}

function parseOctet(part: string): number | undefined {
  if (/^0x[0-9a-f]{1,2}$/i.test(part)) return Number.parseInt(part.slice(2), 16)
  if (/^0[0-7]{1,3}$/.test(part)) return Number.parseInt(part, 8)
  if (/^\d{1,3}$/.test(part)) {
    const value = Number(part)
    return value <= 255 ? value : undefined
  }
  return undefined
}

function readTextFile(reference: string, cwd: string): string | undefined {
  const resolved = path.isAbsolute(reference) ? reference : path.resolve(cwd, reference)
  try {
    const stat = statSync(resolved, { throwIfNoEntry: false })
    if (!stat || !stat.isFile() || stat.size > MAX_TARGET_LIST_BYTES) return undefined
    return readFileSync(resolved, "utf8")
  } catch {
    return undefined
  }
}

/** Lê um arquivo de lista de alvos (`-iL`, `-l`, `-r`) sem estourar memória. */
function readTargetList(reference: string, cwd: string): { targets: string[]; ok: boolean } {
  const content = readTextFile(reference, cwd)
  if (content === undefined) return { targets: [], ok: false }
  const lines = content.split(/\r?\n/).slice(0, MAX_TARGET_LIST_LINES)
  const targets: string[] = []
  for (const line of lines) {
    const text = line.trim()
    if (!text || text.startsWith("#")) continue
    // Arquivo de requisição HTTP (sqlmap -r): o alvo está no Host.
    const hostHeader = /^host\s*:\s*(\S+)/i.exec(text)
    const target = classifyToken(hostHeader ? hostHeader[1]! : text)
    if (target !== undefined) targets.push(target)
  }
  return { targets, ok: true }
}

function formatCommand(argv: readonly string[]): string {
  return argv
    .map((part) => (/\s/.test(part) ? JSON.stringify(part) : part))
    .join(" ")
}

function blockedResult(command: string, reason: string, startedAt: number): GuardedRunResult {
  return {
    blocked: true,
    blockReason: reason,
    command,
    exitCode: null,
    stdout: "",
    stderr: "",
    redacted: false,
    evidenceId: null,
    durationMs: Date.now() - startedAt,
    timedOut: false,
  }
}

function isPureInformational(args: readonly string[]): boolean {
  const tokens = args.map((token) => stripQuotes(token)).filter(Boolean)
  return (
    tokens.length > 0 &&
    tokens.every((token) => token.startsWith("-")) &&
    tokens.some((token) => INFORMATIONAL_FLAGS.has(token))
  )
}

/**
 * Falha fechada de allowlist e interpretadores.
 *
 * - Binário fora de LOCAL_TOOLS/NETWORK_TOOLS/INTERPRETERS é recusado.
 * - Interpretador com arquivo de script (ou código/args arbitrários) é recusado
 *   porque o guard não inspeciona o conteúdo; `sh -c` continua inspecionado
 *   recursivamente com o mesmo tratamento de alvos.
 */
function validateInvocation(argv: readonly string[], depth = 0): string | undefined {
  if (depth > 4) {
    return "Interpretadores aninhados em profundidade excessiva; execução recusada (fail-closed)."
  }
  const effective = resolveEffectiveCommand(argv)
  if (effective === undefined) {
    return "Binário não identificado após os invólucros; execução recusada (fora da allowlist local)."
  }

  if (SHELL_WRAPPERS.has(effective.binary)) {
    const payload = shellPayloadText(effective.args)
    if (payload !== undefined) {
      for (const segment of splitCommandSegments(payload)) {
        const reason = validateInvocation(segment, depth + 1)
        if (reason !== undefined) return reason
      }
      return undefined
    }
    if (isPureInformational(effective.args)) return undefined
    return `Interpretador "${effective.binary}" com arquivo de script não é inspecionável; execução recusada (fail-closed). Use ${effective.binary} -c <comando> para inspeção de alvos ou declare o alvo numa ferramenta de rede reconhecida.`
  }

  if (RUNTIME_INTERPRETERS.has(effective.binary)) {
    if (isPureInformational(effective.args)) return undefined
    return `Interpretador "${effective.binary}" executa script/código sem inspeção de escopo; execução recusada (fail-closed).`
  }

  if (isNetworkToolName(effective.binary) || LOCAL_TOOLS.has(effective.binary)) return undefined

  return `Binário "${effective.binary}" não está na allowlist local conhecida nem é ferramenta de rede reconhecida; execução recusada (fail-closed).`
}

/**
 * Falha fechada para binários de rede.
 *
 * O escopo só pode julgar o que consegue enxergar. Quando o alvo não está no
 * argv em forma reconhecível (lista em arquivo, `sh -c`, endereço não
 * canônico), "nenhum alvo extraído" NÃO significa "nada vai sair da máquina":
 * significa que a checagem não teve o que checar. Nesse caso a execução é
 * recusada em vez de liberada.
 */
function describeUnverifiableTargets(
  networkTool: string | undefined,
  targets: TargetInspection,
  informational: boolean,
  command: string,
  startedAt: number,
): GuardedRunResult | undefined {
  if (networkTool === undefined || informational) return undefined

  const unresolved = targets.unresolvedTargetSources ?? []
  if (unresolved.length > 0) {
    return blockedResult(
      command,
      `A lista de alvos (${unresolved.join(", ")}) não pôde ser lida; o escopo não pode ser verificado. Corrija o caminho ou declare os alvos diretamente.`,
      startedAt,
    )
  }
  if (targets.networkTargets.length === 0) {
    return blockedResult(
      command,
      `"${networkTool}" é um binário de rede e nenhum alvo verificável foi extraído do comando. Declare o alvo explicitamente (ex.: ${networkTool} <host|CIDR>) para que o escopo seja checado.`,
      startedAt,
    )
  }
  return undefined
}

/**
 * Executa um comando nativo sob governança.
 *
 * Ordem deliberada: o escopo é verificado ANTES do spawn. Verificar depois
 * seria inútil — o pacote já teria saído da máquina.
 */
export function runGuardedNative(options: GuardedRunOptions): GuardedRunResult {
  const {
    projectId,
    argv,
    cwd,
    scope,
    store,
    actor = "operator",
    executorId = "local",
    timeoutMs = 30 * 60 * 1000,
    label,
  } = options

  if (!Array.isArray(argv) || argv.length === 0 || !argv[0]?.trim()) {
    throw new GuardedRunUsageError("Informe ao menos um binário para executar.")
  }

  const bin = argv[0]!
  const args = argv.slice(1)
  const command = formatCommand(argv)
  const startedAt = Date.now()

  // --- 1. Escopo, antes de qualquer spawn ---
  // Extrai do ARGV, não da string: extractTargetsFromInput ignora tudo que não
  // seja objeto estruturado, e usar a string aqui faria o escopo não ver alvo
  // nenhum e liberar a execução (falha silenciosa, o oposto do objetivo).
  const targets = extractTargetsFromArgv(argv)
  const networkTool = detectNetworkTool(argv, 0)
  const informational = argv.some((token) => INFORMATIONAL_FLAGS.has(stripQuotes(token)))
  const unverifiable = describeUnverifiableTargets(
    networkTool,
    targets,
    informational,
    command,
    startedAt,
  )
  if (unverifiable !== undefined) return unverifiable

  const verdict = scope.verifyTargets(projectId, targets)
  if (!verdict.allowed) {
    return blockedResult(command, verdict.reason ?? "Alvo fora do escopo autorizado.", startedAt)
  }

  // --- 1b. Allowlist e interpretadores, antes de qualquer spawn ---
  const invocationBlock = validateInvocation(argv)
  if (invocationBlock !== undefined) {
    return blockedResult(command, invocationBlock, startedAt)
  }

  // --- 2. Execução nativa ---
  const res = spawnSync(bin, args, {
    cwd: cwd ?? process.cwd(),
    encoding: "utf8",
    timeout: timeoutMs,
    // Sem shell: evita que metacaracteres do argumento virem comandos.
    shell: false,
    env: options.env ?? process.env,
    maxBuffer: 64 * 1024 * 1024,
  })

  const durationMs = Date.now() - startedAt
  const timedOut = res.error != null && "code" in (res.error as object) && (res.error as NodeJS.ErrnoException).code === "ETIMEDOUT"

  const rawOut = res.stdout ?? ""
  const rawErr = res.stderr ?? ""

  // --- 3. Redação ---
  // Redige o que sai do comando. O que entra (argv) não é redigido de
  // propósito: o operador precisa ver o comando que pediu para rodar, e
  // mascarar isso atrapalharia mais do que protegeria.
  const outRedaction = redactSensitiveContent(rawOut)
  const errRedaction = redactSensitiveContent(rawErr)
  const redacted = outRedaction.redacted || errRedaction.redacted

  // --- 4. Evidência ---
  const executionId = randomUUID()
  const combined = [outRedaction.text, errRedaction.text].filter(Boolean).join("\n")
  const draft: EvidenceDraft = {
    kind: "stdout",
    title: label ? `${label} — ${bin}` : `Execução nativa: ${bin}`,
    source: {
      toolId: bin,
      executorId,
      executionId,
    },
    content: {
      mediaType: "text/plain",
      inlineText: combined,
      byteLength: Buffer.byteLength(combined, "utf8"),
    },
    observedAt: new Date().toISOString(),
    labels: ["native_run", bin],
    redactionApplied: redacted,
  }

  let evidenceId: string | null = null
  try {
    const record = store.storeEvidence(projectId, draft, {
      actor,
      retentionClass: "project",
      applyRedactionBeforeStore: false, // já redigido acima
    })
    evidenceId = record.evidenceId
  } catch {
    // A evidência não pode derrubar a execução: o operador já rodou o comando
    // e perder a saída seria pior que perder o registro.
    evidenceId = null
  }

  return {
    blocked: false,
    blockReason: null,
    command,
    exitCode: res.status,
    stdout: outRedaction.text,
    stderr: errRedaction.text,
    redacted,
    evidenceId,
    durationMs,
    timedOut,
  }
}

/**
 * Mensagem de recusa para o terminal. Existe separada porque o tom importa:
 * "não executei" é diferente de "deu errado", e o operador precisa saber que
 * NADA saiu da máquina.
 */
export function formatBlockedMessage(result: GuardedRunResult): string {
  return [
    "⛔ Execução bloqueada pelo escopo — nada foi executado.",
    "",
    `  comando : ${result.command}`,
    `  motivo  : ${result.blockReason ?? "alvo fora do escopo autorizado"}`,
    "",
    "Se este alvo deveria estar autorizado, atualize o escopo do projeto",
    "antes de rodar. O bloqueio é intencional e não pode ser ignorado aqui.",
  ].join("\n")
}
