import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "bun:test"

import type { ProjectScope } from "../../../cyberlab/contracts/policy.js"
import { EvidenceStore } from "../../../cyberlab/evidence/store.js"
import {
  detectTool,
  extractTargetsFromArgv,
  GuardedRunUsageError,
  formatBlockedMessage,
  runGuardedNative,
} from "../../../cyberlab/guard/native-run.js"
import { ScopeController } from "../../../cyberlab/policy/scope.js"

function makeScope(overrides: Partial<ProjectScope> = {}): ProjectScope {
  return {
    scopeId: "scope-test",
    projectId: "proj-test",
    name: "Lab de teste",
    workspaceRoot: process.cwd(),
    allowedTargets: [{ kind: "cidr", value: "192.168.56.0/24" }],
    blockedTargets: [],
    allowExternalTargets: false,
    active: true,
    updatedAt: new Date().toISOString(),
    ...overrides,
  }
}

let artifactsDir: string
let shimDir: string
let store: EvidenceStore

const SHIMS = ["socat", "wfuzz", "dalfox", "msfconsole", "impacket-secretsdump"] as const
const UNKNOWN_SHIM = "unknown-probe"

let outOfScopeList: string
let inScopeList: string
let missingList: string
let msfOutResource: string
let probeBash: string
let probePython: string
let probeNode: string

function shim(name: string): string {
  return path.join(shimDir, name)
}

beforeAll(() => {
  artifactsDir = mkdtempSync(path.join(tmpdir(), "cyberlab-native-run-"))
  shimDir = path.join(artifactsDir, "shims")
  mkdirSync(shimDir, { recursive: true })
  for (const name of [...SHIMS, UNKNOWN_SHIM]) {
    const target = shim(name)
    writeFileSync(target, `#!/bin/sh\necho "SPAWN_ALLOWED shim=${name} argv=$*"\n`)
    chmodSync(target, 0o755)
  }

  outOfScopeList = path.join(artifactsDir, "out-of-scope.txt")
  inScopeList = path.join(artifactsDir, "in-scope.txt")
  missingList = path.join(artifactsDir, "missing-list.txt")
  writeFileSync(outOfScopeList, "# fora do escopo\n8.8.8.8\n")
  writeFileSync(inScopeList, "# dentro do escopo\n192.168.56.10\n")
  msfOutResource = path.join(artifactsDir, "msf-out.rc")
  writeFileSync(msfOutResource, "setg RHOSTS 8.8.8.8\nrun\n")

  probeBash = path.join(artifactsDir, "probe.sh")
  probePython = path.join(artifactsDir, "probe.py")
  probeNode = path.join(artifactsDir, "probe.js")
  writeFileSync(probeBash, 'echo "SCRIPT_RAN bash marker"\n')
  writeFileSync(probePython, 'print("SCRIPT_RAN python marker")\n')
  writeFileSync(probeNode, 'console.log("SCRIPT_RAN node marker")\n')

  store = new EvidenceStore({
    databasePath: ":memory:",
    artifactsDir,
  })
})

afterAll(() => {
  try {
    store.close()
  } catch {
    // ignore
  }
  try {
    rmSync(artifactsDir, { recursive: true, force: true })
  } catch {
    // ignore
  }
})

function run(argv: string[], options: Partial<ProjectScope> = {}) {
  const scope = new ScopeController()
  scope.setProjectScope(makeScope(options))
  return runGuardedNative({
    projectId: "proj-test",
    argv,
    scope,
    store,
    actor: "test:operator",
    executorId: "kali-vm",
    cwd: process.cwd(),
  })
}

describe("native-run: execução nativa", () => {
  it("roda o binário direto, sem ponte nem shell", () => {
    const r = run(["echo", "ola-cyberlab"])
    expect(r.blocked).toBe(false)
    expect(r.exitCode).toBe(0)
    expect(r.stdout.trim()).toBe("ola-cyberlab")
  })

  it("não interpreta metacaracteres — o argumento não vira outro comando", () => {
    // Se houvesse shell, isto executaria dois comandos. Com shell:false,
    // o ponto-e-vírgula é só texto.
    const r = run(["echo", "a; echo b"])
    expect(r.stdout.trim()).toBe("a; echo b")
  })

  it("propaga o exit code de falha sem travar", () => {
    const r = run(["sh", "-c", "exit 7"])
    expect(r.blocked).toBe(false)
    expect(r.exitCode).toBe(7)
  })
})

describe("native-run: escopo", () => {
  it("recusa ANTES de executar, e não executa nada", () => {
    // 8.8.8.8 está fora de 192.168.56.0/24 e allowExternalTargets é false.
    const r = run(["ping", "-c", "1", "8.8.8.8"])
    expect(r.blocked).toBe(true)
    expect(r.exitCode).toBeNull()
    expect(r.stdout).toBe("")
    expect(r.evidenceId).toBeNull()
  })

  it("permite alvo dentro do escopo", () => {
    const r = run(["echo", "192.168.56.10"])
    expect(r.blocked).toBe(false)
  })

  it("a mensagem de bloqueio diz que nada foi executado", () => {
    const r = run(["ping", "-c", "1", "1.1.1.1"])
    const msg = formatBlockedMessage(r)
    expect(msg).toContain("nada foi executado")
    expect(msg).toContain("ping")
  })

  it("bloqueia tudo quando não há escopo ativo para o projeto", () => {
    const r = run(["echo", "x"], { active: false })
    expect(r.blocked).toBe(true)
  })
})

describe("native-run: redação", () => {
  it("redige segredo que apareça na saída", () => {
    const r = run(["echo", "password=supersecreto123"])
    expect(r.redacted).toBe(true)
    expect(r.stdout).toContain("[REDACTED:SECRET]")
    expect(r.stdout).not.toContain("supersecreto123")
  })

  it("não marca redação quando não há o que redigir", () => {
    const r = run(["echo", "nada-sensivel-aqui"])
    expect(r.redacted).toBe(false)
    expect(r.stdout.trim()).toBe("nada-sensivel-aqui")
  })
})

describe("native-run: evidência", () => {
  it("grava a evidência da execução permitida", () => {
    const r = run(["echo", "evidencia-teste"])
    expect(r.evidenceId).toBeTruthy()

    const record = store.getEvidence(r.evidenceId!)
    expect(record).toBeDefined()
    expect(record!.content.inlineText).toContain("evidencia-teste")
  })

  it("registra cadeia de custódia para a evidência gravada", () => {
    const r = run(["echo", "custodia-teste"])
    const chain = store.getCustodyChain(r.evidenceId!)
    expect(chain.length).toBeGreaterThan(0)
  })

  it("não derruba a execução se a evidência falhar", () => {
    // Um store fechado estoura ao gravar; a saída do comando ainda é válida.
    const closedStore = new EvidenceStore({
      databasePath: ":memory:",
      artifactsDir,
    })
    closedStore.close()

    const scope = new ScopeController()
    scope.setProjectScope(makeScope())
    const r = runGuardedNative({
      projectId: "proj-test",
      argv: ["echo", "sem-store"],
      scope,
      store: closedStore,
    })

    expect(r.exitCode).toBe(0)
    expect(r.stdout.trim()).toBe("sem-store")
    expect(r.evidenceId).toBeNull()
  })
})

describe("native-run: uso", () => {
  it("rejeita argv vazio em vez de spawnar algo indefinido", () => {
    expect(() => run([], {})).toThrow(GuardedRunUsageError)
  })
})

describe("extractTargetsFromArgv: extração de alvos do argv cru", () => {
  it("acha IPv4, CIDR e host:porta", () => {
    expect(extractTargetsFromArgv(["nmap", "10.0.0.5"]).networkTargets).toEqual(["10.0.0.5"])
    expect(extractTargetsFromArgv(["nmap", "10.0.0.0/24"]).networkTargets).toEqual(["10.0.0.0/24"])
    // host:porta → guarda o IP puro, que é o que o escopo compara.
    expect(extractTargetsFromArgv(["curl", "10.0.0.5:8443"]).networkTargets).toEqual(["10.0.0.5"])
  })

  it("extrai o host de uma URL, descartando credenciais, porta e caminho", () => {
    const out = extractTargetsFromArgv([
      "ffuf",
      "-u",
      "https://user:senha123@api.exemplo.com:8443/v1/login?x=1",
    ])
    expect(out.networkTargets).toEqual(["api.exemplo.com"])
  })

  it("ignora flags — -sV e --top-ports não são alvos", () => {
    // Se flags fossem tratados como alvo, todo comando seria bloqueado.
    const out = extractTargetsFromArgv(["nmap", "-sV", "-O", "--top-ports=1000", "-p-"])
    expect(out.networkTargets).toEqual([])
  })

  it("não confunde número de versão nem nome de arquivo com alvo", () => {
    // 1.2.3 tem só 3 octetos; wordlist.txt tem TLD que não é alfabético puro.
    expect(extractTargetsFromArgv(["tool", "--version", "1.2.3"]).networkTargets).toEqual([])
    expect(extractTargetsFromArgv(["ffuf", "-w", "wordlist.txt"]).networkTargets).toEqual([])
  })

  it("acha domínio quando ele é um argumento solto", () => {
    expect(extractTargetsFromArgv(["dig", "exemplo.com.br"]).networkTargets).toEqual([
      "exemplo.com.br",
    ])
  })

  it("não duplica o mesmo alvo repetido", () => {
    const out = extractTargetsFromArgv(["tool", "10.0.0.5", "10.0.0.5"])
    expect(out.networkTargets).toEqual(["10.0.0.5"])
  })

  it("normaliza IPv4 em decimal e hexadecimal", () => {
    // inet_aton aceita estas formas e as ferramentas de rede também.
    expect(extractTargetsFromArgv(["curl", "http://3232235777/"]).networkTargets).toEqual(["192.168.1.1"])
    expect(extractTargetsFromArgv(["curl", "http://0xc0a80101/"]).networkTargets).toEqual(["192.168.1.1"])
    expect(extractTargetsFromArgv(["nmap", "0xA000005"]).networkTargets).toEqual(["10.0.0.5"])
  })

  it("reconhece IPv6 literal, com colchetes e dentro de URL", () => {
    expect(extractTargetsFromArgv(["nmap", "-6", "2001:db8::1"]).networkTargets).toEqual(["2001:db8::1"])
    expect(extractTargetsFromArgv(["curl", "[2001:db8::1]:8443"]).networkTargets).toEqual(["2001:db8::1"])
    expect(extractTargetsFromArgv(["curl", "http://[2001:db8::1]:8080/x"]).networkTargets).toEqual([
      "2001:db8::1",
    ])
    expect(extractTargetsFromArgv(["nmap", "-6", "2001:db8::/32"]).networkTargets).toEqual(["2001:db8::/32"])
  })

  it("expande lista de alvos de arquivo (-iL/-l) e marca arquivo ilegível", () => {
    const listFile = path.join(artifactsDir, "targets.txt")
    writeFileSync(listFile, "# alvos\n192.168.56.10\n8.8.8.8\n")
    const out = extractTargetsFromArgv(["nmap", "-iL", listFile])
    expect(out.networkTargets.sort()).toEqual(["192.168.56.10", "8.8.8.8"])
    expect(out.unresolvedTargetSources).toBeUndefined()

    const missing = extractTargetsFromArgv(["nmap", "-iL", path.join(artifactsDir, "nao-existe.txt")])
    expect(missing.networkTargets).toEqual([])
    expect(missing.unresolvedTargetSources).toEqual([path.join(artifactsDir, "nao-existe.txt")])
  })

  it("não confunde wordlist (-w) com lista de alvos", () => {
    const out = extractTargetsFromArgv(["ffuf", "-w", "wordlist.txt", "-u", "http://192.168.56.10/FUZZ"])
    expect(out.networkTargets).toEqual(["192.168.56.10"])
    expect(out.unresolvedTargetSources).toBeUndefined()
  })
})

describe("native-run: falha fechada para binários de rede", () => {
  it("recusa binário de rede sem alvo verificável", () => {
    const r = run(["nmap", "-sV"])
    expect(r.blocked).toBe(true)
    expect(r.exitCode).toBeNull()
    expect(r.blockReason).toContain("binário de rede")
  })

  it("recusa lista de alvos ilegível em vez de liberar", () => {
    const r = run(["nmap", "-iL", path.join(artifactsDir, "inexistente.txt")])
    expect(r.blocked).toBe(true)
    expect(r.blockReason).toContain("não pôde ser lida")
  })

  it("bloqueia alvo fora do escopo vindo de arquivo de lista", () => {
    const listFile = path.join(artifactsDir, "fora.txt")
    writeFileSync(listFile, "8.8.8.8\n")
    const r = run(["nmap", "-iL", listFile])
    expect(r.blocked).toBe(true)
    expect(r.blockReason).toContain("allowExternalTargets is false")
  })

  it("enxerga o comando escondido em sh -c", () => {
    const r = run(["sh", "-c", "nmap -sV 8.8.8.8"])
    expect(r.blocked).toBe(true)
    expect(r.blockReason).toContain("8.8.8.8")

    const disguised = run(["sh", "-c", "curl http://3232235777/"])
    expect(disguised.blocked).toBe(true)
  })

  it("permite pedido de ajuda sem alvo", () => {
    const r = run(["nmap", "--help"])
    expect(r.blocked).toBe(false)
  })

  it("não afeta binário local sem alvo", () => {
    const r = run(["echo", "sem-alvo"])
    expect(r.blocked).toBe(false)
  })
})

describe("ScopeController: IPv6", () => {
  it("faz match de CIDR IPv6", () => {
    const scope = new ScopeController()
    scope.setProjectScope(
      makeScope({
        allowedTargets: [{ kind: "cidr", value: "2001:db8::/32" }],
        allowExternalTargets: true,
      }),
    )
    expect(scope.verifyTargets("proj-test", { networkTargets: ["2001:db8::1"], workspacePaths: [] }).allowed).toBe(
      true,
    )
    expect(scope.verifyTargets("proj-test", { networkTargets: ["2001:db9::1"], workspacePaths: [] }).allowed).toBe(
      false,
    )
  })

  it("trata ::1 e a forma expandida como o mesmo endereço", () => {
    const scope = new ScopeController()
    scope.setProjectScope(
      makeScope({ allowedTargets: [{ kind: "ip", value: "0:0:0:0:0:0:0:1" }] }),
    )
    expect(scope.verifyTargets("proj-test", { networkTargets: ["::1"], workspacePaths: [] }).allowed).toBe(true)
  })
})

describe("native-run: allowlist local e ferramentas de rede ampliadas", () => {
  it("recusa binário desconhecido mesmo quando existe no PATH", () => {
    const r = run([shim(UNKNOWN_SHIM)])
    expect(r.blocked).toBe(true)
    expect(r.exitCode).toBeNull()
    expect(r.stdout).toBe("")
    expect(r.evidenceId).toBeNull()
    expect(r.blockReason).toContain("allowlist")
  })

  it("respeita invólucros ao classificar o binário efetivo", () => {
    const allowed = run(["env", "MSG=ok", "echo", "wrapper-ok"])
    expect(allowed.blocked).toBe(false)
    expect(allowed.stdout.trim()).toBe("wrapper-ok")

    const blocked = run(["env", "UNKNOWN_PROBE=1", shim(UNKNOWN_SHIM)])
    expect(blocked.blocked).toBe(true)
    expect(blocked.stdout).toBe("")
    expect(blocked.blockReason).toContain("allowlist")

    const unknownInsideShell = run(["sh", "-c", shim(UNKNOWN_SHIM)])
    expect(unknownInsideShell.blocked).toBe(true)
    expect(unknownInsideShell.stdout).toBe("")
    expect(unknownInsideShell.blockReason).toContain("allowlist")
  })

  it("socat: extrai TCP/UDP e bloqueia fora do escopo; libera dentro do escopo", () => {
    expect(extractTargetsFromArgv(["socat", "-", "TCP:8.8.8.8:80"]).networkTargets).toEqual(["8.8.8.8"])
    expect(extractTargetsFromArgv(["socat", "-", "UDP:192.168.56.10:53"]).networkTargets).toEqual(["192.168.56.10"])
    expect(extractTargetsFromArgv(["socat", "-", "TCP-LISTEN:4444"]).networkTargets).toEqual([])

    const blocked = run([shim("socat"), "-", "TCP:8.8.8.8:80"])
    expect(blocked.blocked).toBe(true)
    expect(blocked.stdout).toBe("")
    expect(blocked.blockReason).toContain("8.8.8.8")

    const blockedUdp = run([shim("socat"), "-", "UDP:8.8.8.8:53"])
    expect(blockedUdp.blocked).toBe(true)
    expect(blockedUdp.stdout).toBe("")

    const allowed = run([shim("socat"), "-", "TCP:192.168.56.10:80"])
    expect(allowed.blocked).toBe(false)
    expect(allowed.stdout).toContain("SPAWN_ALLOWED shim=socat")

    const noTarget = run([shim("socat"), "-"])
    expect(noTarget.blocked).toBe(true)
    expect(noTarget.blockReason).toContain("binário de rede")
  })

  it("wfuzz: lê -z file e bloqueia lista fora do escopo ou ilegível", () => {
    const out = extractTargetsFromArgv(["wfuzz", "-z", `file,${outOfScopeList}`])
    expect(out.networkTargets).toEqual(["8.8.8.8"])
    expect(extractTargetsFromArgv(["wfuzz", "-z", `file,${missingList}`]).unresolvedTargetSources).toEqual([
      missingList,
    ])

    const blocked = run([shim("wfuzz"), "-z", `file,${outOfScopeList}`])
    expect(blocked.blocked).toBe(true)
    expect(blocked.stdout).toBe("")
    expect(blocked.blockReason).toContain("8.8.8.8")

    const unreadable = run([shim("wfuzz"), "-z", `file,${missingList}`])
    expect(unreadable.blocked).toBe(true)
    expect(unreadable.blockReason).toContain("não pôde ser lida")

    const allowed = run([shim("wfuzz"), "-z", `file,${inScopeList}`, "-u", "http://192.168.56.10/FUZZ"])
    expect(allowed.blocked).toBe(false)
    expect(allowed.stdout).toContain("SPAWN_ALLOWED shim=wfuzz")
  })

  it("dalfox: lê arquivo de alvos e bloqueia fora do escopo ou ilegível", () => {
    expect(extractTargetsFromArgv(["dalfox", "file", outOfScopeList]).networkTargets).toEqual(["8.8.8.8"])
    expect(extractTargetsFromArgv(["dalfox", "file", missingList]).unresolvedTargetSources).toEqual([
      missingList,
    ])

    const blocked = run([shim("dalfox"), "file", outOfScopeList])
    expect(blocked.blocked).toBe(true)
    expect(blocked.stdout).toBe("")
    expect(blocked.blockReason).toContain("8.8.8.8")

    const allowed = run([shim("dalfox"), "file", inScopeList])
    expect(allowed.blocked).toBe(false)
    expect(allowed.stdout).toContain("SPAWN_ALLOWED shim=dalfox")
  })

  it("msfconsole: extrai RHOSTS/RHOST de -x e de resource file", () => {
    expect(extractTargetsFromArgv(["msfconsole", "-x", "set RHOSTS 8.8.8.8; run"]).networkTargets).toEqual([
      "8.8.8.8",
    ])
    expect(extractTargetsFromArgv(["msfconsole", "-r", msfOutResource]).networkTargets).toEqual(["8.8.8.8"])

    const blockedX = run([shim("msfconsole"), "-x", "set RHOSTS 8.8.8.8"])
    expect(blockedX.blocked).toBe(true)
    expect(blockedX.stdout).toBe("")
    expect(blockedX.blockReason).toContain("8.8.8.8")

    const blockedResource = run([shim("msfconsole"), "-r", msfOutResource])
    expect(blockedResource.blocked).toBe(true)
    expect(blockedResource.stdout).toBe("")

    const allowed = run([shim("msfconsole"), "-x", "set RHOSTS 192.168.56.10"])
    expect(allowed.blocked).toBe(false)
    expect(allowed.stdout).toContain("SPAWN_ALLOWED shim=msfconsole")
  })

  it("impacket: extrai user@host e target-ip e reconhece prefixo impacket-*", () => {
    expect(extractTargetsFromArgv(["impacket-secretsdump", "corp/user:pass@8.8.8.8"]).networkTargets).toEqual([
      "8.8.8.8",
    ])
    expect(extractTargetsFromArgv(["impacket-secretsdump", "-target-ip", "8.8.8.8"]).networkTargets).toEqual([
      "8.8.8.8",
    ])
    expect(detectTool(["impacket-secretsdump", "corp/user:pass@8.8.8.8"])).toBe("impacket-secretsdump")

    const blockedUserHost = run([shim("impacket-secretsdump"), "corp/user:pass@8.8.8.8"])
    expect(blockedUserHost.blocked).toBe(true)
    expect(blockedUserHost.stdout).toBe("")
    expect(blockedUserHost.blockReason).toContain("8.8.8.8")

    const blockedTargetIp = run([shim("impacket-secretsdump"), "-target-ip", "8.8.8.8"])
    expect(blockedTargetIp.blocked).toBe(true)
    expect(blockedTargetIp.stdout).toBe("")

    const allowed = run([shim("impacket-secretsdump"), "corp/user:pass@192.168.56.10"])
    expect(allowed.blocked).toBe(false)
    expect(allowed.stdout).toContain("SPAWN_ALLOWED shim=impacket-secretsdump")
  })
})

describe("native-run: interpretadores com arquivo de script", () => {
  it("recusa bash/python3/node com arquivo de script sem executar", () => {
    for (const argv of [
      ["bash", probeBash],
      ["python3", probePython],
      ["node", probeNode],
    ]) {
      const r = run(argv)
      expect(r.blocked).toBe(true)
      expect(r.exitCode).toBeNull()
      expect(r.stdout).toBe("")
      expect(r.evidenceId).toBeNull()
      expect(r.blockReason).toContain("fail-closed")
    }
  })

  it("recusa interpretador escondido dentro de sh -c", () => {
    const nested = run(["sh", "-c", `bash ${probeBash}`])
    expect(nested.blocked).toBe(true)
    expect(nested.stdout).toBe("")
    expect(nested.blockReason).toContain("Interpretador")

    const runtimeCode = run(["python3", "-c", "print('SCRIPT_RAN')"])
    expect(runtimeCode.blocked).toBe(true)
    expect(runtimeCode.stdout).toBe("")
  })

  it("mantém sh -c inspecionável: alvo fora do escopo bloqueia e comando local roda", () => {
    const blocked = run(["sh", "-c", "curl http://192.0.2.1/"])
    expect(blocked.blocked).toBe(true)
    expect(blocked.stdout).toBe("")

    const local = run(["sh", "-c", "exit 7"])
    expect(local.blocked).toBe(false)
    expect(local.exitCode).toBe(7)

    const safeShell = run(["bash", "-c", "echo safe-payload"])
    expect(safeShell.blocked).toBe(false)
    expect(safeShell.stdout.trim()).toBe("safe-payload")
  })
})
