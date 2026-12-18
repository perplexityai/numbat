import Testing
@testable import NumbatBarCore

@Suite struct NumbatLocatorTests {
    func locator(existing: Set<String>, path: String? = "/usr/bin:/custom/bin") -> NumbatLocator {
        NumbatLocator(homeDirectory: "/Users/me", environmentPath: path, bundledPath: "/App/Resources/numbat") { existing.contains($0) }
    }

    @Test func overrideWinsAndExpandsTilde() {
        let sut = locator(existing: ["/opt/homebrew/bin/numbat"])
        #expect(sut.candidates(override: "~/bin/numbat").first?.hasSuffix("/bin/numbat") == true)
        #expect(sut.candidates(override: "~/bin/numbat").first?.hasPrefix("~") == false)
    }

    @Test func prefersBundledCopyOverSystemInstalls() {
        let sut = locator(existing: ["/App/Resources/numbat", "/opt/homebrew/bin/numbat"])
        #expect(sut.locate() == "/App/Resources/numbat")
    }

    @Test func fallsBackToPathEntries() {
        let sut = locator(existing: ["/custom/bin/numbat"])
        #expect(sut.locate() == "/custom/bin/numbat")
    }

    @Test func returnsNilWhenMissing() {
        #expect(locator(existing: []).locate() == nil)
    }

    @Test func deduplicatesCandidates() {
        let sut = locator(existing: [], path: "/opt/homebrew/bin:/opt/homebrew/bin")
        let candidates = sut.candidates(override: nil)
        #expect(candidates.count == Set(candidates).count)
    }
}
