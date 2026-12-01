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

    @Test(arguments: [("message.assistant", "reply"), ("command.exec", "ran"), ("mcp.call", "call"), ("odd", "odd")])
    func eventTypeLabels(_ raw: String, _ expected: String) {
        #expect(DisplayNames.eventType(raw) == expected)
    }
}
