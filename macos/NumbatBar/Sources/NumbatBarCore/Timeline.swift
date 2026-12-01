import Foundation

/// One normalized event from `numbat timeline --format json`.
public struct TimelineEvent: Decodable, Hashable, Identifiable, Sendable {
    public var eventID: String
    public var eventType: String
    public var actor: String?
    public var timestamp: Date?
    public var toolName: String?
    public var command: String?
    public var filePath: String?
    public var contentPreview: String?
    public var exitCode: Int?

    public var id: String { eventID }

    /// The most informative one-line description numbat recorded for the event.
    public var detail: String {
        if let command, !command.isEmpty { return command }
        if let filePath, !filePath.isEmpty { return filePath }
        if let contentPreview, !contentPreview.isEmpty { return contentPreview }
        if let exitCode { return "exit \(exitCode)" }
        return toolName ?? ""
    }

    enum CodingKeys: String, CodingKey {
        case eventID = "event_id"
        case eventType = "event_type"
        case actor, timestamp, command
        case toolName = "tool_name"
        case filePath = "file_path"
        case contentPreview = "content_preview"
        case exitCode = "exit_code"
    }

    public init(eventID: String, eventType: String, actor: String? = nil, timestamp: Date? = nil, toolName: String? = nil, command: String? = nil, filePath: String? = nil, contentPreview: String? = nil, exitCode: Int? = nil) {
        self.eventID = eventID
        self.eventType = eventType
        self.actor = actor
        self.timestamp = timestamp
        self.toolName = toolName
        self.command = command
        self.filePath = filePath
        self.contentPreview = contentPreview
        self.exitCode = exitCode
    }
}

public struct TimelineSession: Decodable, Hashable, Sendable {
    public var sourceAgent: String?
    public var sessionID: String?
    public var projectPath: String?
    public var events: [TimelineEvent]

    enum CodingKeys: String, CodingKey {
        case sourceAgent = "source_agent"
        case sessionID = "session_id"
        case projectPath = "project_path"
        case events
    }

    public init(sourceAgent: String? = nil, sessionID: String? = nil, projectPath: String? = nil, events: [TimelineEvent]) {
        self.sourceAgent = sourceAgent
        self.sessionID = sessionID
        self.projectPath = projectPath
        self.events = events
    }

    /// The events surrounding the first cited event: `before` events leading up to it, the event itself, and `after` following it.
    public func context(around citedIDs: [String], before: Int = 4, after: Int = 3) -> ArraySlice<TimelineEvent>? {
        guard let index = events.firstIndex(where: { citedIDs.contains($0.eventID) }) else { return nil }
        let lower = max(events.startIndex, index - before)
        let upper = min(events.endIndex, index + after + 1)
        return events[lower..<upper]
    }
}

public struct Timeline: Decodable, Sendable {
    public var sessions: [TimelineSession]

    public init(sessions: [TimelineSession]) {
        self.sessions = sessions
    }

    public static func decode(_ data: Data) throws -> Timeline {
        try NDJSON.makeDecoder().decode(Timeline.self, from: data)
    }
}
