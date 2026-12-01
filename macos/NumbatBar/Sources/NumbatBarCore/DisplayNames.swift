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
        default:
            return sourceAgent.split(separator: "-").map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined(separator: " ")
        }
    }
}
