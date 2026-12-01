import Foundation
import Testing
@testable import NumbatBarCore

/// Exercises NumbatClient against a stub `numbat` script that records its argv.
@Suite struct NumbatClientTests {
    let dir: URL
    let stub: String
    let argvLog: URL

    init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("numbatbar-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        argvLog = dir.appendingPathComponent("argv")
        stub = dir.appendingPathComponent("numbat").path
        let script = """
        #!/bin/sh
        echo "$@" >> '\(argvLog.path)'
        case "$1" in
          scan) echo '{"record_type":"finding","finding_id":"f1","rule_id":"r","severity":"high","title":"t"}'
                echo 'diagnostic noise' >&2 ;;
          agents) echo '[{"agent":"Codex","present":true,"detected":true,"hook":"hooks","wired":"yes"}]' ;;
          timeline) echo '{"sessions":[{"events":[{"event_id":"e","event_type":"session.start"}]}]}' ;;
          version) echo 'numbat dev+abc (schema 0.5.0)' ;;
          hook) if [ "$4" = broken ]; then echo 'unknown agent "broken"' >&2; exit 2; fi ;;
        esac
        """
        FileManager.default.createFile(atPath: stub, contents: Data(script.utf8), attributes: [.posixPermissions: 0o755])
    }

    func argv() throws -> [String] {
        try String(contentsOf: argvLog, encoding: .utf8).split(separator: "\n").map(String.init)
    }

    @Test func scanRequestsFindingsAndIgnoresStderr() async throws {
        let findings = try await NumbatClient(binaryPath: stub).scan()
        #expect(findings.map(\.severity) == [.high])
        #expect(try argv() == ["scan --emit findings"])
    }

    @Test func agentsTimelineAndVersion() async throws {
        let client = NumbatClient(binaryPath: stub)
        #expect(try await client.agents().first?.liveState == .wired)
        #expect(try await client.timeline(artifactPath: "/a b/s.jsonl").sessions.first?.events.count == 1)
        #expect(try await client.version() == "numbat dev+abc (schema 0.5.0)")
        #expect(try argv() == ["agents --format json", "timeline --path /a b/s.jsonl --format json", "version"])
    }

    @Test func hookInstallEmitsAllRecords() async throws {
        try await NumbatClient(binaryPath: stub).installHooks(agent: "claude")
        try await NumbatClient(binaryPath: stub).uninstallHooks(agent: "claude")
        #expect(try argv() == ["hook install --agent claude --emit all", "hook uninstall --agent claude"])
    }

    @Test func hookInstallFailureCarriesStderr() async {
        await #expect(throws: ProcessRunnerError.nonZeroExit(code: 2, stderr: #"unknown agent "broken""#)) {
            try await NumbatClient(binaryPath: stub).installHooks(agent: "broken")
        }
    }

    @Test func missingBinaryThrows() async {
        await #expect(throws: NumbatClientError.binaryNotFound) {
            try await NumbatClient(binaryPath: nil).scan()
        }
    }
}
