import { expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { CyberLabKnowledgeEngine } from "../../../cyberlab/knowledge/curated-library.js"

test("coverage survives partial updates and is mirrored with negative evidence", () => {
  const root = mkdtempSync(path.join(tmpdir(), "investigation-process-"))
  try {
    const engine = new CyberLabKnowledgeEngine({ workspaceRoot: root })
    expect(engine.readInvestigationMemory().coverage).toEqual([])
    const result = engine.updateInvestigationMemory({
      coverage: [{ surface: "/api/items", riskArea: "authorization", outcome: "no_issue_found", evidenceId: "ev-test", recordedAt: new Date().toISOString() }],
    })
    engine.updateInvestigationMemory({ mission: "review" })
    const reopened = new CyberLabKnowledgeEngine({ workspaceRoot: root })
    expect(reopened.readInvestigationMemory().coverage).toEqual(result.memory.coverage)
    const mirror = readFileSync(path.join(root, "vault", result.vaultMirrorPath), "utf8")
    expect(mirror).toContain("no_issue_found")
    expect(mirror).toContain("ev-test")
    expect(mirror).toContain("authorization")
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
