import Foundation

public enum DisplayNames {
    /// Human name for a numbat `source_agent` value.
    public static func agent(_ sourceAgent: String?) -> String {
        guard let sourceAgent, !sourceAgent.isEmpty else { return "Unknown agent" }
        switch sourceAgent {
        case "claude-code": return "Claude Code"
        case "codex": return "Codex"
        case "gemini-cli", "gemini": return "Gemini CLI"
        case "muse-code": return "Muse Code"
        case "opencode": return "OpenCode"
        case "cursor": return "Cursor"
        case "copilot", "copilot-cli": return "Copilot CLI"
        case "windsurf": return "Windsurf"
        case "openclaw": return "OpenClaw"
        case "kimi", "kimi-code": return "Kimi Code"
        case "pi": return "Pi"
        case "omp": return "omp"
        default:
            return sourceAgent.split(separator: "-").map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined(separator: " ")
        }
    }

    /// Short label for a numbat event type, sized for the timeline's label column.
    public static func eventType(_ eventType: String) -> String {
        switch eventType {
        case "prompt.user": "prompt"
        case "message.assistant": "reply"
        case "command.exec": "ran"
        case "command.result": "result"
        case "file.read": "read"
        case "file.write": "wrote"
        case "file.delete": "deleted"
        case "tool.call": "tool"
        case "tool.result": "tool result"
        case "session.start": "start"
        case "session.end": "end"
        case "message.reasoning": "thinking"
        case "permission.requested": "asked"
        case "permission.approved": "approved"
        case "permission.denied": "denied"
        case "config.agent", "config.mcp": "config"
        case "network.indicator": "network"
        default: eventType.split(separator: ".").last.map(String.init) ?? eventType
        }
    }
}
