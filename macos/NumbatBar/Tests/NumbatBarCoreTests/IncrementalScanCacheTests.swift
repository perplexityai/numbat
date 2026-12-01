import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct IncrementalScanCacheTests {
    func finding(_ id: String, file: String?) -> Finding {
        var f = makeFinding(id, agent: "omp")
        f.evidence = file.map { [EvidenceRef(localPath: $0)] } ?? []
        return f
    }

    let t0 = Date(timeIntervalSince1970: 0)
    let t1 = Date(timeIntervalSince1970: 1)

    @Test func emptyCacheOrNewBinaryNeedsFullScan() async {
        let cache = IncrementalScanCache()
        #expect(await cache.plan(files: ["/a": t0], binaryStamp: "v1") == .full)
        await cache.applyFull([], files: ["/a": t0], binaryStamp: "v1")
        #expect(await cache.plan(files: ["/a": t0], binaryStamp: "v2") == .full)
    }

    @Test func plansOnlyChangedAddedAndRemovedFiles() async {
        let cache = IncrementalScanCache()
        await cache.applyFull([], files: ["/a": t0, "/b": t0, "/gone": t0], binaryStamp: "v1")
        let plan = await cache.plan(files: ["/a": t0, "/b": t1, "/new": t0], binaryStamp: "v1")
        #expect(plan == .partial(changed: ["/b", "/new"], removed: ["/gone"]))
    }

    @Test func partialScanReplacesOnlyRescannedFiles() async {
        let cache = IncrementalScanCache()
        await cache.applyFull([finding("a1", file: "/a"), finding("b1", file: "/b"), finding("c1", file: "/c"), finding("x", file: nil)],
                              files: ["/a": t0, "/b": t0, "/c": t0], binaryStamp: "v1")
        await cache.applyPartial([finding("b2", file: "/b")], changed: ["/b"], removed: ["/c"], files: ["/a": t0, "/b": t1])
        #expect(Set(await cache.findings.map(\.id)) == ["a1", "b2", "x"])
        #expect(await cache.plan(files: ["/a": t0, "/b": t1], binaryStamp: "v1") == .partial(changed: [], removed: []))
    }

    @Test func persistedCacheSurvivesRelaunchWithExactMtimes() async {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("cache-\(UUID().uuidString).json")
        let fractional = Date(timeIntervalSinceReferenceDate: 786_293_215.123456789)
        var f = finding("a1", file: "/a")
        f.timestamp = Date(timeIntervalSince1970: 1_764_600_000.5)
        await IncrementalScanCache(storeURL: url).applyFull([f], files: ["/a": fractional], binaryStamp: "v1")

        let reloaded = IncrementalScanCache(storeURL: url)
        #expect(await reloaded.plan(files: ["/a": fractional], binaryStamp: "v1") == .partial(changed: [], removed: []))
        #expect(await reloaded.findings.map(\.id) == ["a1"])
        #expect(await reloaded.findings.first?.timestamp == f.timestamp)
    }

    @Test func corruptStoreStartsEmpty() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("cache-\(UUID().uuidString).json")
        try Data("not json".utf8).write(to: url)
        #expect(await IncrementalScanCache(storeURL: url).plan(files: [:], binaryStamp: "v1") == .full)
    }

    @Test func listsNestedJsonlFilesOnly() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sessions-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("proj/sub"), withIntermediateDirectories: true)
        for name in ["proj/a.jsonl", "proj/sub/b.jsonl", "proj/notes.txt"] {
            FileManager.default.createFile(atPath: dir.appendingPathComponent(name).path, contents: Data())
        }
        let files = IncrementalScanCache.sessionFiles(under: dir.path)
        #expect(files.keys.map { URL(fileURLWithPath: $0).lastPathComponent }.sorted() == ["a.jsonl", "b.jsonl"])
    }
}
