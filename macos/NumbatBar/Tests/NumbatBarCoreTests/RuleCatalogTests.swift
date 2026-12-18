import Testing
@testable import NumbatBarCore

@Suite struct RuleCatalogTests {
    @Test func builtInCatalogLoadsShippedRules() throws {
        let catalog = RuleCatalog.builtIn
        #expect(catalog.count > 40)
        let rule = try #require(catalog["secrets.read_private_key"])
        #expect(rule.severity == .high)
        #expect(!rule.description.isEmpty)
        #expect(!rule.description.contains("\n"))
    }

    @Test func abbreviatedCategoriesGetFriendlyNames() {
        #expect(RuleCatalog.categoryName("exfil") == "Exfiltration")
        #expect(RuleCatalog.categoryName("recon") == "Reconnaissance")
        #expect(RuleCatalog.categoryName("chain") == "Multi-step chain")
        #expect(RuleCatalog.categoryName("brandnew") == "Brandnew")
        #expect(RuleInfo.category(of: "source.git_remote_tamper") == "source")
        #expect(RuleInfo.category(of: "nodots") == "nodots")
    }

    @Test func unknownRuleIsNil() {
        #expect(RuleCatalog.builtIn["custom.operator_rule"] == nil)
    }
}
