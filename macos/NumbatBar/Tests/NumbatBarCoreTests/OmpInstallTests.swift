import Testing
@testable import NumbatBarCore

@Suite struct OmpInstallTests {
    @Test func detectsSessionsOrExtensionsDirectory() {
        #expect(OmpInstall.detect(homeDirectory: "/h") { $0 == "/h/.omp/agent/sessions" }?.agentDir == "/h/.omp/agent")
        #expect(OmpInstall.detect(homeDirectory: "/h") { $0 == "/h/.omp/agent/extensions" } != nil)
        #expect(OmpInstall.detect(homeDirectory: "/h") { _ in false } == nil)
    }

    @Test func ownsOnlyPathsInsideItsDirectory() {
        let omp = OmpInstall(agentDir: "/h/.omp/agent")
        #expect(omp.owns(path: "/h/.omp/agent/sessions/a.jsonl"))
        #expect(!omp.owns(path: "/h/.omp/agent-other/a.jsonl"))
        #expect(!omp.owns(path: "/h/.pi/agent/sessions/a.jsonl"))
    }

    @Test func relabelsPiAndOmpEvidenceButNotOthers() {
        let omp = OmpInstall(agentDir: "/h/.omp/agent")
        var byPath = makeFinding("p", agent: "unknown")
        byPath.evidence = [EvidenceRef(localPath: "/h/.omp/agent/sessions/s.jsonl")]
        let relabeled = omp.relabel([makeFinding("a", agent: "pi"), byPath, makeFinding("c", agent: "codex")])
        #expect(relabeled.map(\.sourceAgent) == ["omp", "omp", "codex"])
    }

    @Test func agentRowComesFromPiRow() {
        let omp = OmpInstall(agentDir: "/h/.omp/agent")
        let rows = [
            AgentStatus(agent: "Codex", setupHint: "install: numbat hook install --agent codex"),
            AgentStatus(agent: "Pi", wired: "yes", setupHint: "install: numbat hook install --agent pi"),
        ]
        let row = omp.agentRow(fromPiScopedAgents: rows)
        #expect(row?.agent == "omp")
        #expect(row?.liveState == .wired)
        #expect(row?.environment == omp.environment)
        #expect(omp.agentRow(fromPiScopedAgents: [rows[0]]) == nil)
    }
}
