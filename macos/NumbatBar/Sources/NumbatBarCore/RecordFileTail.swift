import Foundation

/// Incrementally reads finding records that numbat's live hooks append to an NDJSON file.
/// Keeps a byte offset, buffers a trailing partial line, and restarts when the file shrinks
/// (rotated or truncated).
public struct RecordFileTail: Sendable {
    public let path: String
    /// Applied to every finding read from this file, e.g. to label omp records.
    public let sourceAgentOverride: String?
    private var offset: UInt64 = 0
    private var partial = Data()

    public init(path: String, sourceAgentOverride: String? = nil) {
        self.path = path
        self.sourceAgentOverride = sourceAgentOverride
    }

    /// Findings appended since the previous call. A missing file yields nothing.
    public mutating func readNew() -> [Finding] {
        guard let handle = FileHandle(forReadingAtPath: path) else { return [] }
        defer { try? handle.close() }
        let size = (try? handle.seekToEnd()) ?? 0
        if size < offset {
            offset = 0
            partial.removeAll()
        }
        guard size > offset else { return [] }
        try? handle.seek(toOffset: offset)
        let chunk = handle.readData(ofLength: Int(size - offset))
        offset += UInt64(chunk.count)

        var data = partial
        data.append(chunk)
        if let lastNewline = data.lastIndex(of: UInt8(ascii: "\n")) {
            partial = Data(data[data.index(after: lastNewline)...])
            data = Data(data[...lastNewline])
        } else {
            partial = data
            return []
        }
        var findings = NDJSON.findings(in: data)
        if let sourceAgentOverride {
            for index in findings.indices { findings[index].sourceAgent = sourceAgentOverride }
        }
        return findings
    }
}
