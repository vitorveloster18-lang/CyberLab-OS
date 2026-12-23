import { describe, expect, test } from "bun:test"

import { catalogSummary, detectTools } from "../../../cyberlab/tools/inventory.js"
import { parseFfufJson, parseNmapXml, parseNucleiJsonl } from "../../../cyberlab/tools/parsers.js"
import { GuardedTmuxSession, type TmuxRunner } from "../../../cyberlab/tools/tmux-session.js"
import { validateSkillManifest } from "../../../cyberlab/registry/skill-manifest.js"
import { reconcileScopeState } from "../../../cyberlab/policy/scope-reconcile.js"

describe("inventory", () => {
  test("detecta presença, ausência e versão sem tráfego", () => {
    const catalog = detectTools({
      pathEnv: "/fake/bin",
      resolve: (name) => (name === "nmap" ? "/fake/bin/nmap" : null),
      runVersion: () => "Nmap version 7.991",
    })
    const nmap = catalog.tools.find((t) => t.name === "nmap")
    expect(nmap?.present).toBe(true)
    expect(nmap?.version).toContain("7.991")
    expect(catalog.summary.missing).toBeGreaterThan(0)
    expect(catalogSummary(catalog)).toContain("Presença ≠ capacidade")
  })
})

describe("parsers", () => {
  test("nmap XML: host up, porta aberta, fechada fora", () => {
    const xml = `<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
      <hostnames><hostname name="lab.local" type="PTR"/></hostnames>
      <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25"/></port>
      <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
      </ports></host></nmaprun>`
    const summary = parseNmapXml(xml)
    expect(summary.hostsUp).toBe(1)
    expect(summary.hosts[0]?.openPorts).toEqual([
      { port: 443, protocol: "tcp", service: "https", product: "nginx 1.25" },
    ])
  })

  test("nuclei JSONL: severidades e linha quebrada contada", () => {
    const jsonl = [
      JSON.stringify({ "template-id": "cve-x", "matched-at": "https://lab.local", info: { severity: "high", name: "X" } }),
      "não é json",
      "",
    ].join("\n")
    const summary = parseNucleiJsonl(jsonl)
    expect(summary.total).toBe(1)
    expect(summary.bySeverity["high"]).toBe(1)
    expect(summary.unparsed).toBe(1)
  })

  test("ffuf JSON: hits e status", () => {
    const summary = parseFfufJson(JSON.stringify({
      results: [{ url: "https://lab.local/admin", status: 200, length: 1234, words: 56 }],
    }))
    expect(summary.total).toBe(1)
    expect(summary.byStatus["200"]).toBe(1)
    expect(parseFfufJson("quebrado").unparsed).toBe(1)
  })
})

describe("tmux sob guarda", () => {
  const fakeRunner = (pane: string): TmuxRunner & { sent: string[][] } => {
    const sent: string[][] = []
    return {
      sent,
      run(args) {
        sent.push(args)
        return { status: 0, stdout: args[0] === "capture-pane" ? pane : "", stderr: "" }
      },
    }
  }

  test("guard recusa: nada é digitado", async () => {
    const runner = fakeRunner("user@kali:~$ ")
    const session = new GuardedTmuxSession({
      name: "teste",
      runner,
      guard: () => ({ allowed: false, reason: "fora do escopo" }),
      sleep: async () => {},
    })
    const result = await session.send("nmap alvo-fora-do-escopo")
    expect(result.sent).toBe(false)
    expect(runner.sent.some((a) => a[0] === "send-keys")).toBe(false)
  })

  test("sem prompt: input às cegas proibido", async () => {
    const runner = fakeRunner("processando...")
    const session = new GuardedTmuxSession({
      name: "teste",
      runner,
      guard: () => ({ allowed: true, reason: null }),
      promptTimeoutMs: 1,
      pollMs: 1,
      sleep: async () => {},
    })
    const result = await session.send("id")
    expect(result.sent).toBe(false)
    expect(runner.sent.some((a) => a[0] === "send-keys")).toBe(false)
  })

  test("guard aprova + prompt: envia e fecha registrado", async () => {
    const runner = fakeRunner("msf6 > ")
    const session = new GuardedTmuxSession({
      name: "msf lab",
      runner,
      guard: () => ({ allowed: true, reason: null }),
      sleep: async () => {},
    })
    expect(session.sessionName).toBe("cyberlab-msf-lab")
    const result = await session.send("version")
    expect(result.sent).toBe(true)
    session.close()
    expect(session.log.map((e) => e.event)).toContain("close")
  })
})

describe("skill manifest", () => {
  test("rascunho ok; validada sem exercisedIn recusa; privilégio recusa", () => {
    const ok = validateSkillManifest({
      generatedAt: "2026-12-22T00:00:00Z",
      skills: [{ id: "hunt-idor", path: ".opencode/skills/hunt-idor", state: "rascunho", batch: "hunt-web", grantsExecutionPrivileges: false }],
    })
    expect(ok.valid).toBe(true)
    const bad = validateSkillManifest({
      generatedAt: "2026-12-22T00:00:00Z",
      skills: [{ id: "x", path: ".opencode/skills/x", state: "validada", batch: "hunt-web", grantsExecutionPrivileges: false }],
    })
    expect(bad.valid).toBe(false)
  })
})

describe("scope reconcile", () => {
  test("arquivo ativo × memória inativa = divergência", () => {
    const result = reconcileScopeState(
      { present: true, allowExternalTargets: true, label: "meta-muse" },
      ["scope.json ausente / allowExternal false"],
    )
    expect(result.consistent).toBe(false)
    expect(result.warnings[0]).toContain("DIVERGÊNCIA")
  })

  test("consistente quando memória acompanha o arquivo", () => {
    const result = reconcileScopeState(
      { present: true, allowExternalTargets: true, label: "meta-muse" },
      ["escopo ativo, allowExternalTargets: true"],
    )
    expect(result.consistent).toBe(true)
  })
})
