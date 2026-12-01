import NumbatBarCore
import SwiftUI

/// Findings grouped by rule. Groups with several findings collapse to one row until expanded.
struct FindingListView: View {
    let groups: [RuleGroup]
    let newIDs: Set<String>
    let onSelect: (Finding) -> Void
    let onAcknowledge: ([String]) -> Void
    let onMuteRule: (String) -> Void

    @State private var expanded: Set<String>

    init(groups: [RuleGroup], newIDs: Set<String>, expanded: Set<String> = [], onSelect: @escaping (Finding) -> Void, onAcknowledge: @escaping ([String]) -> Void, onMuteRule: @escaping (String) -> Void) {
        self.groups = groups
        self.newIDs = newIDs
        self.onSelect = onSelect
        self.onAcknowledge = onAcknowledge
        self.onMuteRule = onMuteRule
        _expanded = State(initialValue: expanded)
    }

    var body: some View {
        LazyVStack(alignment: .leading, spacing: 2) {
            ForEach(groups) { group in
                if group.findings.count == 1, let finding = group.findings.first {
                    FindingRow(finding: finding, isNew: newIDs.contains(finding.id), indent: false)
                        .contentShape(Rectangle())
                        .onTapGesture { onSelect(finding) }
                        .contextMenu { menu([finding.id], group: group) }
                } else {
                    groupHeader(group)
                    if expanded.contains(group.id) {
                        ForEach(group.findings) { finding in
                            FindingRow(finding: finding, isNew: newIDs.contains(finding.id), indent: true)
                                .contentShape(Rectangle())
                                .onTapGesture { onSelect(finding) }
                                .contextMenu { menu([finding.id], group: group) }
                        }
                    }
                }
            }
        }
    }

    private func groupHeader(_ group: RuleGroup) -> some View {
        let isOpen = expanded.contains(group.id)
        let freshCount = group.findings.filter { newIDs.contains($0.id) }.count
        return Button {
            withAnimation(.easeOut(duration: 0.15)) {
                if isOpen { expanded.remove(group.id) } else { expanded.insert(group.id) }
            }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: group.severity.symbol)
                    .foregroundStyle(group.severity.color)
                    .frame(width: 16)
                VStack(alignment: .leading, spacing: 1) {
                    Text(group.title)
                        .lineLimit(1)
                    Text(groupSubtitle(group, freshCount: freshCount))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 4)
                Text("\(group.findings.count)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Image(systemName: "chevron.right")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .rotationEffect(.degrees(isOpen ? 90 : 0))
            }
            .padding(.vertical, 5)
            .padding(.horizontal, 6)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .contextMenu { menu(group.findings.map(\.id), group: group, label: "Mark All \(group.findings.count) Reviewed") }
        .accessibilityHint(isOpen ? "Collapse" : "Expand")
    }

    private func groupSubtitle(_ group: RuleGroup, freshCount: Int) -> String {
        var parts = [group.agents.map(DisplayNames.agent).joined(separator: ", ")]
        if let latest = group.latest { parts.append("latest \(RelativeTime.string(latest))") }
        if freshCount > 0 { parts.append("\(freshCount) new") }
        return parts.filter { !$0.isEmpty }.joined(separator: " · ")
    }

    @ViewBuilder
    private func menu(_ ids: [String], group: RuleGroup, label: String = "Mark Reviewed") -> some View {
        Button(label) { onAcknowledge(ids) }
        Divider()
        Button("Mute “\(group.title)”") { onMuteRule(group.ruleID) }
    }
}

struct FindingRow: View {
    let finding: Finding
    let isNew: Bool
    let indent: Bool

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: finding.severity.symbol)
                .foregroundStyle(finding.severity.color)
                .frame(width: 16)
                .opacity(indent ? 0 : 1)
            VStack(alignment: .leading, spacing: 1) {
                // Inside a group every row shares the title, so lead with what differs.
                if indent, let gist = finding.gist {
                    Text(gist)
                        .font(.callout.monospaced())
                        .lineLimit(1)
                        .truncationMode(.middle)
                } else {
                    Text(indent ? DisplayNames.agent(finding.sourceAgent) : finding.title)
                        .lineLimit(1)
                }
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            if isNew {
                Text("New")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
            }
        }
        .padding(.vertical, 4)
        .padding(.horizontal, 6)
        .padding(.leading, indent ? 18 : 0)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
    }

    private var subtitle: String {
        var parts: [String] = []
        if !indent || finding.gist != nil { parts.append(DisplayNames.agent(finding.sourceAgent)) }
        if let when = finding.occurredAt { parts.append(RelativeTime.string(when)) }
        if !indent, let gist = finding.gist { parts.append(gist) }
        return parts.joined(separator: " · ")
    }
}
