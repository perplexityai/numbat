import Foundation

/// Finding severity as emitted by numbat rules, ordered from least to most severe.
public enum Severity: String, Codable, CaseIterable, Comparable, Sendable {
    case info
    case low
    case medium
    case high
    case critical

    private var rank: Int {
        switch self {
        case .info: 0
        case .low: 1
        case .medium: 2
        case .high: 3
        case .critical: 4
        }
    }

    public static func < (lhs: Severity, rhs: Severity) -> Bool {
        lhs.rank < rhs.rank
    }

    public var label: String {
        rawValue.capitalized
    }

    /// Unknown severities from newer rule packs decode as `.info` instead of failing the whole record.
    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Severity(rawValue: raw.lowercased()) ?? .info
    }
}
