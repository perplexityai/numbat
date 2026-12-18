import Foundation
import Testing
@testable import NumbatBarCore

func makeFinding(_ id: String, rule: String = "r.x", severity: Severity = .low, agent: String? = "codex", at seconds: TimeInterval? = nil) -> Finding {
    Finding(findingID: id, ruleID: rule, title: "title \(rule)", severity: severity, sourceAgent: agent, timestamp: seconds.map { Date(timeIntervalSince1970: $0) })
}

@Suite struct FindingSummaryTests {
    @Test func countsAndHighest() {
        let summary = FindingSummary(findings: [makeFinding("a"), makeFinding("b", severity: .high), makeFinding("c")])
        #expect(summary.total == 3)
        #expect(summary.count(.low) == 2)
        #expect(summary.count(.critical) == 0)
        #expect(summary.highest == .high)
        #expect(summary.count(atLeast: .medium) == 1)
        #expect(summary.count(atLeast: .low) == 3)
    }

    @Test func emptySummaryHasNoHighest() {
        #expect(FindingSummary(findings: []).highest == nil)
    }

    @Test func groupsOrderBySeverityThenRecency() {
        let groups = FindingSummary.groups([
            makeFinding("1", rule: "old.low", severity: .low, at: 100),
            makeFinding("2", rule: "new.low", severity: .low, at: 300),
            makeFinding("3", rule: "crit", severity: .critical, at: 1),
            makeFinding("4", rule: "new.low", severity: .low, agent: "claude-code", at: 200),
        ])
        #expect(groups.map(\.ruleID) == ["crit", "new.low", "old.low"])
        #expect(groups[1].findings.map(\.id) == ["2", "4"])
        #expect(groups[1].agents == ["claude-code", "codex"])
        #expect(groups[1].latest == Date(timeIntervalSince1970: 300))
    }
}
