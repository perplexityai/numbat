import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct RecordFileTailTests {
    let path = FileManager.default.temporaryDirectory.appendingPathComponent("tail-\(UUID().uuidString).ndjson").path

    func line(_ id: String) -> String {
        #"{"record_type":"finding","finding_id":"\#(id)","rule_id":"r","severity":"medium","source_agent":"pi"}"# + "\n"
    }

    func append(_ text: String) throws {
        if !FileManager.default.fileExists(atPath: path) { FileManager.default.createFile(atPath: path, contents: nil) }
        let handle = try #require(FileHandle(forWritingAtPath: path))
        try handle.seekToEnd()
        handle.write(Data(text.utf8))
        try handle.close()
    }

    @Test func missingFileYieldsNothing() {
        var tail = RecordFileTail(path: path)
        #expect(tail.readNew().isEmpty)
    }

    @Test func readsOnlyAppendedRecords() throws {
        var tail = RecordFileTail(path: path)
        try append(line("a"))
        #expect(tail.readNew().map(\.id) == ["a"])
        #expect(tail.readNew().isEmpty)
        try append(line("b") + line("c"))
        #expect(tail.readNew().map(\.id) == ["b", "c"])
    }

    @Test func buffersPartialLinesUntilComplete() throws {
        var tail = RecordFileTail(path: path)
        let full = line("a")
        try append(String(full.prefix(20)))
        #expect(tail.readNew().isEmpty)
        try append(String(full.dropFirst(20)))
        #expect(tail.readNew().map(\.id) == ["a"])
    }

    @Test func restartsAfterTruncation() throws {
        var tail = RecordFileTail(path: path)
        try append(line("a") + line("b"))
        _ = tail.readNew()
        try Data(line("c").utf8).write(to: URL(fileURLWithPath: path))
        #expect(tail.readNew().map(\.id) == ["c"])
    }

    @Test func overridesSourceAgent() throws {
        var tail = RecordFileTail(path: path, sourceAgentOverride: "omp")
        try append(line("a"))
        #expect(tail.readNew().first?.sourceAgent == "omp")
    }
}
