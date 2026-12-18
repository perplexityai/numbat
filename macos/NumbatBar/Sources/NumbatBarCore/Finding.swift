import Foundation

/// A pointer to the on-disk artifact line that produced a finding.
public struct EvidenceRef: Codable, Hashable, Sendable {
    public var artifactType: String?
    public var localPath: String?
    public var line: Int?
    public var jsonPointer: String?

    enum CodingKeys: String, CodingKey {
        case artifactType = "artifact_type"
        case localPath = "local_path"
        case line
        case jsonPointer = "json_pointer"
    }

    public init(artifactType: String? = nil, localPath: String? = nil, line: Int? = nil, jsonPointer: String? = nil) {
        self.artifactType = artifactType
        self.localPath = localPath
        self.line = line
        self.jsonPointer = jsonPointer
    }
}

/// A numbat `finding` record (schema 0.5.x). Only the fields the menu bar shows are decoded.
public struct Finding: Codable, Hashable, Identifiable, Sendable {
    public var findingID: String
    public var ruleID: String
    public var title: String
    public var severity: Severity
    public var confidence: String?
    public var sourceAgent: String?
    public var sourceType: String?
    public var sessionID: String?
    public var timestamp: Date?
    public var detectedAt: Date?
    public var contentPreview: String?
    /// The command a live hook saw, when the finding came from a pre-action hook.
    public var observedCommand: String?
    public var tags: [String]
    public var evidence: [EvidenceRef]
    /// Event IDs the rule matched on; used to locate the finding inside `numbat timeline`.
    public var citedEventIDs: [String]

    public var id: String { findingID }

    /// When the underlying activity happened, falling back to when numbat noticed it.
    public var occurredAt: Date? { timestamp ?? detectedAt }

    /// One line that tells this finding apart from others of the same rule: the command it
    /// saw, else the content preview. Whitespace (including newlines) is collapsed.
    public var gist: String? {
        for candidate in [observedCommand, contentPreview] {
            guard let candidate else { continue }
            let line = candidate.split(whereSeparator: \.isWhitespace).joined(separator: " ")
            if !line.isEmpty { return line }
        }
        return nil
    }

    enum CodingKeys: String, CodingKey {
        case findingID = "finding_id"
        case ruleID = "rule_id"
        case title
        case severity
        case confidence
        case sourceAgent = "source_agent"
        case sourceType = "source_type"
        case sessionID = "session_id"
        case timestamp
        case detectedAt = "detected_at"
        case contentPreview = "observed_content_preview"
        case observedCommand = "observed_command"
        case tags
        case evidence = "evidence_refs"
        case citedEventIDs = "cited_event_ids"
    }

    public init(
        findingID: String,
        ruleID: String,
        title: String,
        severity: Severity,
        confidence: String? = nil,
        sourceAgent: String? = nil,
        sourceType: String? = nil,
        sessionID: String? = nil,
        timestamp: Date? = nil,
        detectedAt: Date? = nil,
        contentPreview: String? = nil,
        tags: [String] = [],
        evidence: [EvidenceRef] = [],
        citedEventIDs: [String] = []
    ) {
        self.findingID = findingID
        self.ruleID = ruleID
        self.title = title
        self.severity = severity
        self.confidence = confidence
        self.sourceAgent = sourceAgent
        self.sourceType = sourceType
        self.sessionID = sessionID
        self.timestamp = timestamp
        self.detectedAt = detectedAt
        self.contentPreview = contentPreview
        self.tags = tags
        self.evidence = evidence
        self.citedEventIDs = citedEventIDs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        findingID = try c.decode(String.self, forKey: .findingID)
        ruleID = try c.decode(String.self, forKey: .ruleID)
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ruleID
        severity = try c.decodeIfPresent(Severity.self, forKey: .severity) ?? .info
        confidence = try c.decodeIfPresent(String.self, forKey: .confidence)
        sourceAgent = try c.decodeIfPresent(String.self, forKey: .sourceAgent)
        sourceType = try c.decodeIfPresent(String.self, forKey: .sourceType)
        sessionID = try c.decodeIfPresent(String.self, forKey: .sessionID)
        timestamp = try c.decodeIfPresent(Date.self, forKey: .timestamp)
        detectedAt = try c.decodeIfPresent(Date.self, forKey: .detectedAt)
        contentPreview = try c.decodeIfPresent(String.self, forKey: .contentPreview)
        observedCommand = try c.decodeIfPresent(String.self, forKey: .observedCommand)
        tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
        evidence = try c.decodeIfPresent([EvidenceRef].self, forKey: .evidence) ?? []
        citedEventIDs = try c.decodeIfPresent([String].self, forKey: .citedEventIDs) ?? []
    }
}
