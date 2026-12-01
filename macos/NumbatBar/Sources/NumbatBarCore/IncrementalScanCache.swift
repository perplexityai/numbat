import Foundation

/// Remembers findings per session file so a rescan only re-reads files that changed.
/// omp keeps gigabytes of history; a full `numbat scan` of it takes minutes, while the
/// handful of sessions touched since the last scan take about a second.
public actor IncrementalScanCache {
    public enum Plan: Equatable, Sendable {
        /// No usable cache, or the numbat binary changed (rules may differ): scan everything.
        case full
        /// Rescan `changed` files and drop findings of `removed` ones.
        case partial(changed: [String], removed: [String])
    }

    private var modified: [String: Date] = [:]
    private var findingsByFile: [String: [Finding]] = [:]
    /// Findings whose evidence names no file; refreshed only by full scans.
    private var unattributed: [Finding] = []
    private var binaryStamp: String?

    public init() {}

    public func plan(files: [String: Date], binaryStamp: String) -> Plan {
        guard self.binaryStamp == binaryStamp else { return .full }
        let changed = files.filter { modified[$0.key] != $0.value }.keys.sorted()
        let removed = modified.keys.filter { files[$0] == nil }.sorted()
        return .partial(changed: changed, removed: removed)
    }

    public func applyFull(_ findings: [Finding], files: [String: Date], binaryStamp: String) {
        findingsByFile = [:]
        unattributed = []
        for finding in findings {
            if let path = finding.evidence.first?.localPath {
                findingsByFile[Self.key(path), default: []].append(finding)
            } else {
                unattributed.append(finding)
            }
        }
        modified = files
        self.binaryStamp = binaryStamp
    }

    public func applyPartial(_ findings: [Finding], changed: [String], removed: [String], files: [String: Date]) {
        for path in changed + removed { findingsByFile[path] = nil }
        for finding in findings {
            findingsByFile[finding.evidence.first?.localPath.map(Self.key) ?? "", default: []].append(finding)
        }
        modified = files
    }

    public var findings: [Finding] {
        findingsByFile.keys.sorted().flatMap { findingsByFile[$0] ?? [] } + unattributed
    }

    /// Every `*.jsonl` under `directory` with its modification date.
    public nonisolated static func sessionFiles(under directory: String) -> [String: Date] {
        let root = URL(fileURLWithPath: directory)
        guard let walker = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.contentModificationDateKey, .isRegularFileKey]) else { return [:] }
        var files: [String: Date] = [:]
        for case let url as URL in walker where url.pathExtension == "jsonl" {
            let values = try? url.resourceValues(forKeys: [.contentModificationDateKey, .isRegularFileKey])
            guard values?.isRegularFile == true, let date = values?.contentModificationDate else { continue }
            files[Self.key(url.path)] = date
        }
        return files
    }

    /// Symlink-resolved path, so numbat's reported evidence paths and enumerated files agree
    /// (e.g. `/var` vs `/private/var`).
    nonisolated static func key(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    }
}
