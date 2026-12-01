import Foundation

/// Findings sharing one rule, the unit the popover lists.
public struct RuleGroup: Identifiable, Hashable, Sendable {
    public var ruleID: String
    public var title: String
    public var severity: Severity
    public var findings: [Finding]

    public var id: String { ruleID }
    public var latest: Date? { findings.compactMap(\.occurredAt).max() }
    public var agents: [String] { Array(Set(findings.compactMap(\.sourceAgent))).sorted() }
}

/// Aggregates the findings the user has not acknowledged.
public struct FindingSummary: Equatable, Sendable {
    public var counts: [Severity: Int]
    public var highest: Severity?
    public var total: Int

    public init(findings: [Finding]) {
        var counts: [Severity: Int] = [:]
        for finding in findings { counts[finding.severity, default: 0] += 1 }
        self.counts = counts
        self.highest = findings.map(\.severity).max()
        self.total = findings.count
    }

    public func count(_ severity: Severity) -> Int { counts[severity] ?? 0 }

    /// Findings at or above `threshold`; the menu bar badge shows this so low-signal
    /// findings never inflate the number that asks for attention.
    public func count(atLeast threshold: Severity) -> Int {
        counts.reduce(0) { $0 + ($1.key >= threshold ? $1.value : 0) }
    }

    /// Groups findings by rule, most severe first, then most recent first.
    public static func groups(_ findings: [Finding]) -> [RuleGroup] {
        Dictionary(grouping: findings, by: \.ruleID).map { ruleID, items in
            let sorted = items.sorted { ($0.occurredAt ?? .distantPast) > ($1.occurredAt ?? .distantPast) }
            return RuleGroup(ruleID: ruleID, title: sorted[0].title, severity: items.map(\.severity).max() ?? .info, findings: sorted)
        }
        .sorted {
            if $0.severity != $1.severity { return $0.severity > $1.severity }
            return ($0.latest ?? .distantPast) > ($1.latest ?? .distantPast)
        }
    }
}
