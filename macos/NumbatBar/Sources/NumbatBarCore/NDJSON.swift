import Foundation

/// Decodes numbat NDJSON record streams.
public enum NDJSON {
    /// numbat timestamps are RFC 3339 with variable fractional precision (0–9 digits).
    public static func parseDate(_ string: String) -> Date? {
        let withFraction = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
        if let date = try? withFraction.parse(normalizeFraction(string)) { return date }
        return try? Date.ISO8601FormatStyle().parse(string)
    }

    /// Foundation's ISO 8601 parser only accepts up to 3 fractional digits; trim longer fractions.
    private static func normalizeFraction(_ s: String) -> String {
        guard let dot = s.firstIndex(of: ".") else { return s }
        let fracStart = s.index(after: dot)
        let fracEnd = s[fracStart...].firstIndex(where: { !$0.isNumber }) ?? s.endIndex
        let digits = s[fracStart..<fracEnd]
        guard digits.count > 3 else { return s }
        return String(s[..<fracStart]) + digits.prefix(3) + s[fracEnd...]
    }

    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let raw = try decoder.singleValueContainer().decode(String.self)
            guard let date = parseDate(raw) else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "bad timestamp \(raw)"))
            }
            return date
        }
        return decoder
    }

    private struct RecordType: Decodable {
        let recordType: String?
        enum CodingKeys: String, CodingKey { case recordType = "record_type" }
    }

    /// Returns every `finding` record in `data`, skipping other record types and malformed lines.
    public static func findings(in data: Data) -> [Finding] {
        let decoder = makeDecoder()
        var result: [Finding] = []
        for line in data.split(separator: UInt8(ascii: "\n")) where !line.isEmpty {
            let lineData = Data(line)
            guard let kind = try? decoder.decode(RecordType.self, from: lineData), kind.recordType == "finding" else { continue }
            if let finding = try? decoder.decode(Finding.self, from: lineData) {
                result.append(finding)
            }
        }
        return result
    }
}
