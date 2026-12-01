import Foundation
import Testing
@testable import NumbatBarCore

/// Drives NumbatClient's omp scanning against a stub numbat and a real temp session tree.
@Suite struct IncrementalOmpScanTests {
    let root: URL
    let stub: String
    let argvLog: URL
    let omp: OmpInstall

    init() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("omp-inc-\(UUID().uuidString)")
        let sessions = root.appendingPathComponent("agent/sessions/proj")
        try FileManager.default.createDirectory(at: sessions, withIntermediateDirectories: true)
        omp = OmpInstall(agentDir: root.appendingPathComponent("agent").path)
        argvLog = root.appendingPathComponent("argv")
        stub = root.appendingPathComponent("numbat").path
        // Emits one finding per session file: all files for a full scan, the --path files otherwise.
        let script = """
        #!/bin/sh
        echo "$@" >> '\(argvLog.path)'
        [ "$1" = scan ] || exit 0
        emit() { echo "{\\"record_type\\":\\"finding\\",\\"finding_id\\":\\"f-$(basename "$1")-$(stat -f %m "$1")\\",\\"rule_id\\":\\"r\\",\\"severity\\":\\"medium\\",\\"source_agent\\":\\"pi\\",\\"evidence_refs\\":[{\\"local_path\\":\\"$1\\"}]}"; }
        if [ "$2" = "--agent" ]; then
          find "$PI_CODING_AGENT_DIR/sessions" -name '*.jsonl' | while read f; do emit "$f"; done
        else
          while [ $# -gt 0 ]; do [ "$1" = --path ] && emit "$2"; shift; done
        fi
        """
        FileManager.default.createFile(atPath: stub, contents: Data(script.utf8), attributes: [.posixPermissions: 0o755])
        for name in ["a", "b"] { try write(name, at: Date(timeIntervalSince1970: 1_000)) }
    }

    func write(_ name: String, at date: Date) throws {
        let path = omp.sessionsDir + "/proj/\(name).jsonl"
        FileManager.default.createFile(atPath: path, contents: Data("{}\n".utf8))
        try FileManager.default.setAttributes([.modificationDate: date], ofItemAtPath: path)
    }

    func scanCalls() throws -> [String] {
        try String(contentsOf: argvLog, encoding: .utf8).split(separator: "\n").map(String.init).filter { $0.hasPrefix("scan") }
    }

    @Test func secondScanOnlyRereadsChangedFiles() async throws {
        let cache = IncrementalScanCache()
        let client = NumbatClient(binaryPath: stub, omp: omp, ompCache: cache)
        let first = try await client.scan().findings.filter { $0.sourceAgent == "omp" }
        #expect(first.count == 2)

        try write("b", at: Date(timeIntervalSince1970: 2_000))
        try write("c", at: Date(timeIntervalSince1970: 1_000))
        let second = try await client.scan().findings.filter { $0.sourceAgent == "omp" }

        #expect(Set(second.map(\.id)) == ["f-a.jsonl-1000", "f-b.jsonl-2000", "f-c.jsonl-1000"])
        let ompScans = try scanCalls().filter { $0 != "scan --emit findings" }
        #expect(ompScans.count == 2)
        #expect(ompScans[0] == "scan --agent pi --emit findings")
        #expect(ompScans[1].hasPrefix("scan --emit findings --path "))
        #expect(!ompScans[1].contains("a.jsonl"))
        #expect(ompScans[1].contains("b.jsonl") && ompScans[1].contains("c.jsonl"))
    }

    @Test func unchangedTreeRunsNoOmpScan() async throws {
        let client = NumbatClient(binaryPath: stub, omp: omp, ompCache: IncrementalScanCache())
        _ = try await client.scan()
        _ = try await client.scan()
        #expect(try scanCalls().filter { $0 != "scan --emit findings" }.count == 1)
    }

    @Test func deletedSessionDropsItsFindings() async throws {
        let client = NumbatClient(binaryPath: stub, omp: omp, ompCache: IncrementalScanCache())
        _ = try await client.scan()
        try FileManager.default.removeItem(atPath: omp.sessionsDir + "/proj/a.jsonl")
        let after = try await client.scan().findings.filter { $0.sourceAgent == "omp" }
        #expect(after.map(\.id) == ["f-b.jsonl-1000"])
    }
}
