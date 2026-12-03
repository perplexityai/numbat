import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct AgentStatusTests {
    @Test func decodesAgentsJSON() throws {
        let json = """
        [{"agent":"Claude Code","present":true,"detected":true,"at_rest":"found transcripts","hook":"hooks","wired":"no","setup_hint":"install: numbat hook install --agent claude","at_rest_scan_incomplete":false},
         {"agent":"Windsurf / Devin Desktop","present":true,"detected":true,"at_rest":"none found","hook":"hooks","wired":"yes","setup_hint":"install shared Cascade hooks: numbat hook install --agent windsurf"},
         {"agent":"Amp","present":true,"detected":true,"hook":"plugin","wired":"no","setup_hint":"install: numbat hook install --agent amp; reload Amp plugins"}]
        """
        let agents = try AgentStatus.decodeList(Data(json.utf8))
        #expect(agents.map(\.cliName) == ["claude", "windsurf", "amp"])
        #expect(agents.map(\.liveState) == [.notWired, .wired, .notWired])
    }

    @Test(arguments: [
        ("yes", AgentStatus.LiveState.wired),
        ("no", .notWired),
        ("n/a", .unsupported),
        ("error (cannot read config)", .error("error (cannot read config)")),
    ])
    func mapsWiredColumn(_ raw: String, _ expected: AgentStatus.LiveState) {
        #expect(AgentStatus(agent: "x", wired: raw).liveState == expected)
    }

    @Test func hintWithoutAgentFlagHasNoCLIName() {
        #expect(AgentStatus(agent: "x", setupHint: "n/a").cliName == nil)
    }

    @Test func rankingPutsWiredThenBusiestAgentsFirst() {
        let agents = [
            AgentStatus(agent: "Claude Code", atRest: "found transcripts"),
            AgentStatus(agent: "Cursor", atRest: "none found"),
            AgentStatus(agent: "Codex", wired: "yes"),
            AgentStatus(agent: "Gemini CLI", atRest: "found transcripts"),
            AgentStatus(agent: "omp"),
        ]
        let findings = [makeFinding("1", agent: "omp"), makeFinding("2", agent: "omp"), makeFinding("3", agent: "claude-code")]
        let ranked = AgentStatus.rankedByActivity(agents, findings: findings).map(\.agent)
        #expect(ranked == ["Codex", "omp", "Claude Code", "Gemini CLI", "Cursor"])
    }
}
