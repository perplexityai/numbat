import Foundation

/// One row of `numbat agents --format json`.
public struct AgentStatus: Codable, Hashable, Identifiable, Sendable {
    public var agent: String
    public var present: Bool
    public var detected: Bool
    public var atRest: String?
    public var hook: String?
    public var wired: String?
    public var setupHint: String?
    /// Extra environment for numbat commands acting on this agent (omp reuses Pi with PI_CODING_AGENT_DIR).
    public var environment: [String: String] = [:]

    public var id: String { agent }

    /// Live-capture wiring state derived from numbat's `wired` column (`yes`, `no`, `n/a`, `error (…)`).
    public enum LiveState: Equatable, Sendable {
        case wired
        case notWired
        case unsupported
        case error(String)
    }

    public var liveState: LiveState {
        let raw = (wired ?? "n/a").trimmingCharacters(in: .whitespaces)
        switch raw.lowercased() {
        case "yes": return .wired
        case "no": return .notWired
        case "n/a", "": return .unsupported
        default: return raw.lowercased().hasPrefix("error") ? .error(raw) : .unsupported
        }
    }

    /// The `--agent` value numbat expects, taken from the setup hint (`… --agent claude`).
    public var cliName: String? {
        guard let setupHint, let range = setupHint.range(of: "--agent ") else { return nil }
        let rest = setupHint[range.upperBound...]
        let name = rest.prefix(while: { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
        return name.isEmpty ? nil : String(name)
    }

    enum CodingKeys: String, CodingKey {
        case agent, present, detected, hook, wired
        case atRest = "at_rest"
        case setupHint = "setup_hint"
    }

    public init(agent: String, present: Bool = true, detected: Bool = true, atRest: String? = nil, hook: String? = nil, wired: String? = nil, setupHint: String? = nil) {
        self.agent = agent
        self.present = present
        self.detected = detected
        self.atRest = atRest
        self.hook = hook
        self.wired = wired
        self.setupHint = setupHint
    }

    public static func decodeList(_ data: Data) throws -> [AgentStatus] {
        try JSONDecoder().decode([AgentStatus].self, from: data)
    }

    /// Orders agents the user actually uses first: wired ones, then by finding count, then those
    /// with saved transcripts. Ties keep numbat's order.
    public static func rankedByActivity(_ agents: [AgentStatus], findings: [Finding]) -> [AgentStatus] {
        var counts: [String: Int] = [:]
        for finding in findings { counts[DisplayNames.agent(finding.sourceAgent), default: 0] += 1 }
        func key(_ agent: AgentStatus) -> (Int, Int, Int) {
            let hasTranscripts = agent.atRest?.hasPrefix("found") == true
            return (agent.liveState == .wired ? 1 : 0, counts[agent.agent] ?? 0, hasTranscripts ? 1 : 0)
        }
        return agents.enumerated().sorted { lhs, rhs in
            let l = key(lhs.element), r = key(rhs.element)
            return l != r ? l > r : lhs.offset < rhs.offset
        }.map(\.element)
    }
}
