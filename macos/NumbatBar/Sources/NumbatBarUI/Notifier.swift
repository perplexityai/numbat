import Foundation
import NumbatBarCore
import UserNotifications

/// Posts one banner per scan, summarizing every new finding that crossed the threshold.
public final class UserNotifier: FindingNotifier, @unchecked Sendable {
    public init() {}

    private var center: UNUserNotificationCenter? {
        // UNUserNotificationCenter traps outside an app bundle (e.g. `swift run`).
        Bundle.main.bundleIdentifier == nil ? nil : .current()
    }

    public func requestAuthorization() {
        center?.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    public func notify(_ findings: [Finding]) async {
        guard let center, let worst = findings.max(by: { $0.severity < $1.severity }) else { return }
        let content = UNMutableNotificationContent()
        if findings.count == 1 {
            content.title = worst.title
            content.subtitle = "\(worst.severity.label) · \(DisplayNames.agent(worst.sourceAgent))"
        } else {
            content.title = "\(findings.count) new agent findings"
            content.subtitle = "Worst: \(worst.title)"
        }
        content.body = RuleCatalog.builtIn[worst.ruleID]?.description ?? worst.ruleID
        content.sound = worst.severity >= .high ? .default : nil
        content.threadIdentifier = "numbat.findings"
        let request = UNNotificationRequest(identifier: "numbat.\(worst.id)", content: content, trigger: nil)
        try? await center.add(request)
    }
}
