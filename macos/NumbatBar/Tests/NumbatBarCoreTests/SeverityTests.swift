import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct SeverityTests {
    @Test func ordersFromInfoToCritical() {
        #expect(Severity.allCases.sorted() == [.info, .low, .medium, .high, .critical])
        #expect(Severity.critical > .high)
    }

    @Test func unknownSeverityDecodesAsInfo() throws {
        let decoded = try JSONDecoder().decode([Severity].self, from: Data(#"["HIGH","catastrophic"]"#.utf8))
        #expect(decoded == [.high, .info])
    }
}
