import Foundation

public struct RuleInfo: Codable, Hashable, Sendable {
    public var id: String
    public var title: String
    public var description: String
    public var severity: Severity

    /// The rule family, e.g. `secrets` for `secrets.read_private_key`.
    public var category: String { RuleInfo.category(of: id) }

    public static func category(of ruleID: String) -> String {
        ruleID.split(separator: ".", maxSplits: 1).first.map(String.init) ?? ruleID
    }
}

/// Human-readable metadata for numbat's built-in rules, generated from the YAML catalog
/// by `tools/rulecatalog`. Custom operator rules are simply absent.
public struct RuleCatalog: Sendable {
    private let byID: [String: RuleInfo]

    public init(rules: [RuleInfo]) {
        byID = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { _, last in last })
    }

    public static let builtIn: RuleCatalog = {
        guard let url = Bundle.module.url(forResource: "rule-catalog", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let rules = try? JSONDecoder().decode([RuleInfo].self, from: data)
        else { return RuleCatalog(rules: []) }
        return RuleCatalog(rules: rules)
    }()

    public subscript(ruleID: String) -> RuleInfo? { byID[ruleID] }

    public var count: Int { byID.count }

    /// Display names for rule families.
    public static func categoryName(_ category: String) -> String {
        switch category {
        case "secrets": "Secrets"
        case "exfil": "Exfiltration"
        case "exec": "Execution"
        case "integrity": "Integrity"
        case "impact": "Impact"
        case "tamper": "Guardrail tampering"
        case "chain": "Multi-step chain"
        case "source": "Source control"
        case "persistence": "Persistence"
        case "privilege": "Privilege"
        case "lateral": "Lateral movement"
        case "recon": "Reconnaissance"
        default: category.capitalized
        }
    }
}
