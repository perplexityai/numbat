import Foundation

/// Keyboard navigation over the findings list as displayed: single-finding groups show as
/// one finding row, larger groups as a header followed by their findings when expanded.
public enum ListNavigation {
    public enum Item: Hashable, Sendable {
        case group(String)
        case finding(String)
    }

    public static func items(_ groups: [RuleGroup], expanded: Set<String>) -> [Item] {
        groups.flatMap { group -> [Item] in
            if group.findings.count == 1, let only = group.findings.first { return [.finding(only.id)] }
            let header = Item.group(group.id)
            return expanded.contains(group.id) ? [header] + group.findings.map { .finding($0.id) } : [header]
        }
    }

    /// The item `offset` rows from `current`, clamped to the list. Without a current item, moving
    /// down starts at the top and moving up at the bottom.
    public static func move(from current: Item?, by offset: Int, in items: [Item]) -> Item? {
        guard !items.isEmpty else { return nil }
        guard let current, let index = items.firstIndex(of: current) else {
            return offset >= 0 ? items.first : items.last
        }
        return items[min(max(index + offset, 0), items.count - 1)]
    }
}
