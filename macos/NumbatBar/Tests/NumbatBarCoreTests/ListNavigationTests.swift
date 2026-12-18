import Testing
@testable import NumbatBarCore

@Suite struct ListNavigationTests {
    let groups = [
        RuleGroup(ruleID: "solo", title: "", severity: .high, findings: [makeFinding("s")]),
        RuleGroup(ruleID: "many", title: "", severity: .medium, findings: [makeFinding("m1"), makeFinding("m2")]),
        RuleGroup(ruleID: "last", title: "", severity: .low, findings: [makeFinding("l")]),
    ]

    @Test func collapsedGroupsShowOnlyHeaders() {
        #expect(ListNavigation.items(groups, expanded: []) == [.finding("s"), .group("many"), .finding("l")])
    }

    @Test func expandedGroupsIncludeTheirFindings() {
        #expect(ListNavigation.items(groups, expanded: ["many"]) == [.finding("s"), .group("many"), .finding("m1"), .finding("m2"), .finding("l")])
    }

    @Test func movementClampsAndStartsAtTheRightEnd() {
        let items = ListNavigation.items(groups, expanded: [])
        #expect(ListNavigation.move(from: nil, by: 1, in: items) == .finding("s"))
        #expect(ListNavigation.move(from: nil, by: -1, in: items) == .finding("l"))
        #expect(ListNavigation.move(from: .finding("s"), by: -1, in: items) == .finding("s"))
        #expect(ListNavigation.move(from: .group("many"), by: 1, in: items) == .finding("l"))
        #expect(ListNavigation.move(from: .finding("l"), by: 1, in: items) == .finding("l"))
    }

    @Test func cursorOnVanishedItemRestarts() {
        let items = ListNavigation.items(groups, expanded: [])
        #expect(ListNavigation.move(from: .finding("m2"), by: 1, in: items) == .finding("s"))
        #expect(ListNavigation.move(from: nil, by: 1, in: []) == nil)
    }
}
