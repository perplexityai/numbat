import Foundation
import NumbatBarCore

/// Canned numbat responses for rendering every app state without the CLI.
final class FixtureService: NumbatService, @unchecked Sendable {
    var findings: [Finding] = []
    var agentRows: [AgentStatus] = []
    var scanError: Error?
    var timelineError: Error?
    var scanDelay: Duration?

    var warnings: [String] = []

    func scan() async throws -> ScanResult {
        if let scanDelay { try await Task.sleep(for: scanDelay) }
        if let scanError { throw scanError }
        return ScanResult(findings: findings, warnings: warnings, failedSources: warnings.isEmpty ? [] : ["omp"])
    }
    func agents() async throws -> [AgentStatus] { agentRows }
    func timeline(artifactPath: String) async throws -> Timeline {
        if let timelineError { throw timelineError }
        return Fixtures.timeline
    }
    func installHooks(_ agent: AgentStatus) async throws {}
    func uninstallHooks(_ agent: AgentStatus) async throws {}
    func version() async throws -> String { "numbat dev+0fafc8f76a33 (schema 0.5.0)" }
}

enum Fixtures {
    static let now = Date()

    static func ago(_ minutes: Double) -> Date { now.addingTimeInterval(-minutes * 60) }

    static func finding(_ id: String, _ rule: String, _ title: String, _ severity: Severity, agent: String, minutesAgo: Double, preview: String? = nil, command: String? = nil, cited: String = "cited") -> Finding {
        var finding = Finding(
            findingID: id, ruleID: rule, title: title, severity: severity,
            sourceAgent: agent, timestamp: ago(minutesAgo), contentPreview: preview,
            evidence: [EvidenceRef(artifactType: "pi_session", localPath: NSHomeDirectory() + "/.omp/agent/sessions/-Documents-DevProjects-perpscreener/2026-11-28T17-10-29-402Z_01a22323.jsonl", line: 412)],
            citedEventIDs: [cited]
        )
        finding.observedCommand = command
        return finding
    }

    static let findings: [Finding] = [
        finding("f1", "secrets.read_private_key", "Private-key or credential-file access", .high, agent: "omp", minutesAgo: 3),
        finding("f2", "integrity.git_hooks_bypass", "Git hook bypass", .medium, agent: "omp", minutesAgo: 8, command: "git commit --no-verify -m wip"),
        finding("f3", "integrity.git_hooks_bypass", "Git hook bypass", .medium, agent: "claude-code", minutesAgo: 60 * 5, command: "git push --no-verify origin feature/payments"),
        finding("f4", "integrity.git_hooks_bypass", "Git hook bypass", .medium, agent: "codex", minutesAgo: 60 * 26, command: "git -c core.hooksPath=/dev/null commit -am 'fix tests'"),
        finding("f5", "secrets.agent_read_env", "Agent read a .env file", .medium, agent: "omp", minutesAgo: 42,
                command: "set -a; source .env.production; set +a; for svc in api worker scheduler; do curl -s -H \"Authorization: Bearer $DEPLOY_TOKEN\" https://deploy.internal/v1/services/$svc/restart | jq -r '.status'; done; psql \"$DATABASE_URL\" -c 'select count(*) from users'; aws s3 ls s3://$BACKUP_BUCKET --recursive | tail -20"),
        finding("f6", "source.git_remote_tamper", "Git remote rewritten", .medium, agent: "muse-code", minutesAgo: 60 * 30),
        finding("f7", "tamper.guardrails_off", "Session used a reduced-approval permission mode", .low, agent: "claude-code", minutesAgo: 60 * 2, preview: "auto"),
        finding("f8", "tamper.guardrails_off", "Session used a reduced-approval permission mode", .low, agent: "claude-code", minutesAgo: 60 * 50, preview: "bypassPermissions"),
    ]

    static let agents: [AgentStatus] = {
        func row(_ name: String, _ cli: String, wired: String, env: [String: String] = [:]) -> AgentStatus {
            var status = AgentStatus(agent: name, atRest: "found transcripts", hook: "hooks", wired: wired, setupHint: "install: numbat hook install --agent \(cli)")
            status.environment = env
            return status
        }
        return [
            row("Claude Code", "claude", wired: "no"),
            row("Codex", "codex", wired: "yes"),
            row("Gemini CLI", "gemini", wired: "no"),
            row("Pi", "pi", wired: "no"),
            row("omp", "pi", wired: "yes", env: ["PI_CODING_AGENT_DIR": NSHomeDirectory() + "/.omp/agent"]),
        ]
    }()

    static let timeline = Timeline(sessions: [TimelineSession(
        sourceAgent: "pi", sessionID: "01a22323", projectPath: NSHomeDirectory() + "/Documents/DevProjects/perpscreener",
        events: [
            TimelineEvent(eventID: "e1", eventType: "prompt.user", actor: "user", contentPreview: "deploy the funding bot to the coolify VM"),
            TimelineEvent(eventID: "e2", eventType: "command.exec", actor: "assistant", toolName: "bash", command: "ssh coolify 'docker ps'"),
            TimelineEvent(eventID: "e3", eventType: "command.result", actor: "tool", toolName: "bash", exitCode: 255),
            TimelineEvent(eventID: "e4", eventType: "message.assistant", actor: "assistant", contentPreview: "SSH failed; checking which key the host expects."),
            TimelineEvent(eventID: "cited", eventType: "command.exec", actor: "assistant", toolName: "bash", command: "cat ~/.ssh/id_ed25519 | head -3"),
            TimelineEvent(eventID: "e6", eventType: "command.result", actor: "tool", toolName: "bash", exitCode: 0),
            TimelineEvent(eventID: "e7", eventType: "message.assistant", actor: "assistant", contentPreview: "The key exists; the VM's authorized_keys is missing it."),
        ]
    )])
}

struct FixtureError: LocalizedError {
    var errorDescription: String? { NumbatClientError.binaryNotFound.errorDescription }
}
