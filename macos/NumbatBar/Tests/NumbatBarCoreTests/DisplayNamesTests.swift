import Testing
@testable import NumbatBarCore

@Suite struct DisplayNamesTests {
    @Test(arguments: [
        ("claude-code", "Claude Code"),
        ("muse-code", "Muse Code"),
        ("opencode", "OpenCode"),
        ("factory-droid", "Factory Droid"),
        ("", "Unknown agent"),
    ])
    func agentNames(_ raw: String, _ expected: String) {
        #expect(DisplayNames.agent(raw) == expected)
    }

    @Test func nilAgentIsUnknown() {
        #expect(DisplayNames.agent(nil) == "Unknown agent")
    }
}
