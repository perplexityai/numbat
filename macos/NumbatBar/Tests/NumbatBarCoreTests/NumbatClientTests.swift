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
        echo "${PI_CODING_AGENT_DIR:+[pi-dir=$PI_CODING_AGENT_DIR] }$@" >> '\(argvLog.path)'
        echo "$0" >> '\(dir.path)/exe'
        if [ -n "$PI_CODING_AGENT_DIR" ]; then
          case "$1" in
            scan) echo '{"record_type":"finding","finding_id":"f2","rule_id":"r","severity":"medium","source_agent":"pi"}'
                  echo '{"record_type":"finding","finding_id":"f1","rule_id":"r","severity":"high","source_agent":"pi"}' ;;
            agents) echo '[{"agent":"Pi","present":true,"detected":true,"hook":"plugin","wired":"no","setup_hint":"install: numbat hook install --agent pi"}]' ;;
          esac
          exit 0
        fi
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
        let findings = try await NumbatClient(binaryPath: stub).scan().findings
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

    func agent(_ name: String, environment: [String: String] = [:]) -> AgentStatus {
        var row = AgentStatus(agent: name, setupHint: "install: numbat hook install --agent \(name)")
        row.environment = environment
        return row
    }

    /// Temp home so hook installs never touch the real ~/.numbat/bin.
    var home: String { dir.appendingPathComponent("home").path }

    func executables() throws -> [String] {
        try String(contentsOf: dir.appendingPathComponent("exe"), encoding: .utf8).split(separator: "\n").map(String.init)
    }

    @Test func hookInstallWritesFindingsToTheLiveRecordFile() async throws {
        let client = NumbatClient(binaryPath: stub, homeDirectory: home)
        try await client.installHooks(agent("claude"))
        try await client.uninstallHooks(agent("claude"))
        #expect(try argv() == [
            "hook install --agent claude --emit findings --output file --output-file \(home)/.numbat/records.ndjson",
            "hook uninstall --agent claude",
        ])
    }

    @Test func hooksRunFromTheStableCopySoTheyOutliveTheApp() async throws {
        try await NumbatClient(binaryPath: stub, homeDirectory: home).installHooks(agent("claude"))
        let stable = StableCLI.path(homeDirectory: home)
        #expect(try executables() == [stable])
        #expect(FileManager.default.contentsEqual(atPath: stable, andPath: stub))
    }

    @Test func hookInstallFailureCarriesStderr() async {
        await #expect(throws: ProcessRunnerError.nonZeroExit(code: 2, stderr: #"unknown agent "broken""#)) {
            try await NumbatClient(binaryPath: stub, homeDirectory: home).installHooks(agent("broken"))
        }
    }

    @Test func agentWithoutHookHintIsRejected() async {
        await #expect(throws: NumbatClientError.agentNotHookable("Mystery")) {
            try await NumbatClient(binaryPath: stub, homeDirectory: home).installHooks(AgentStatus(agent: "Mystery"))
        }
    }

    // MARK: omp

    let omp = OmpInstall(agentDir: "/h/.omp/agent")

    @Test func ompScanRunsPiAgainstOmpDirAndRelabels() async throws {
        let findings = try await NumbatClient(binaryPath: stub, omp: omp).scan().findings
        #expect(findings.map(\.id) == ["f1", "f2"])
        #expect(findings.map(\.sourceAgent) == [nil, "omp"])
        #expect(try Set(argv()) == ["scan --emit findings", "[pi-dir=/h/.omp/agent] scan --agent pi --emit findings"])
    }

    @Test func ompAppearsAsItsOwnAgentRow() async throws {
        let agents = try await NumbatClient(binaryPath: stub, omp: omp).agents()
        #expect(agents.map(\.agent) == ["Codex", "omp"])
        #expect(agents.last?.cliName == "pi")
        #expect(agents.last?.environment == ["PI_CODING_AGENT_DIR": "/h/.omp/agent"])
    }

    @Test func ompHooksUseOmpDirAndSeparateRecordFile() async throws {
        let client = NumbatClient(binaryPath: stub, omp: omp, homeDirectory: home)
        try await client.installHooks(agent("pi", environment: omp.environment))
        #expect(try argv() == ["[pi-dir=/h/.omp/agent] hook install --agent pi --emit findings --output file --output-file \(home)/.numbat/omp-records.ndjson"])
    }

    @Test func ompTimelineGetsOmpEnvironmentOnlyForOmpPaths() async throws {
        let client = NumbatClient(binaryPath: stub, omp: omp)
        _ = try? await client.timeline(artifactPath: "/h/.omp/agent/sessions/x.jsonl")
        _ = try await client.timeline(artifactPath: "/h/.pi/agent/sessions/x.jsonl")
        #expect(try argv() == [
            "[pi-dir=/h/.omp/agent] timeline --path /h/.omp/agent/sessions/x.jsonl --format json",
            "timeline --path /h/.pi/agent/sessions/x.jsonl --format json",
        ])
    }

    @Test func ompFailureKeepsStandardFindingsAndCachedOmpOnes() async throws {
        let cache = IncrementalScanCache()
        var cached = makeFinding("cached-omp", agent: "omp")
        cached.evidence = [EvidenceRef(localPath: "/h/.omp/agent/sessions/x.jsonl")]
        await cache.applyFull([cached], files: [:], binaryStamp: "irrelevant")
        // The cache stamp never matches the stub binary, so the omp side runs a full scan; make it fail.
        let failing = dir.appendingPathComponent("failing-numbat").path
        let script = """
        #!/bin/sh
        if [ -n "$PI_CODING_AGENT_DIR" ]; then echo 'corrupt session' >&2; exit 1; fi
        echo '{"record_type":"finding","finding_id":"std","rule_id":"r","severity":"high"}'
        """
        FileManager.default.createFile(atPath: failing, contents: Data(script.utf8), attributes: [.posixPermissions: 0o755])
        let result = try await NumbatClient(binaryPath: failing, omp: omp, ompCache: cache).scan()
        #expect(result.findings.map(\.id) == ["std", "cached-omp"])
        #expect(result.failedSources == ["omp"])
        #expect(result.warnings.first?.contains("corrupt session") == true)
    }

    @Test func missingBinaryThrows() async {
        await #expect(throws: NumbatClientError.binaryNotFound) {
            try await NumbatClient(binaryPath: nil).scan()
        }
    }
}
