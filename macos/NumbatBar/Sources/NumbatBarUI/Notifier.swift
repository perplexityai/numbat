import AppKit
import Foundation
import NumbatBarCore
import os
import UserNotifications

/// Posts one banner per scan, summarizing every new finding that crossed the threshold.
public final class UserNotifier: NSObject, FindingNotifier, UNUserNotificationCenterDelegate, @unchecked Sendable {
    public enum Status: Equatable, Sendable {
        case allowed
        case notAsked
        case denied
        case unavailable
    }

    private let log = Logger(subsystem: "ai.perplexity.numbat.bar", category: "notifications")

    /// Called with the finding ID when the user clicks a notification.
    @MainActor public var onOpenFinding: ((String) -> Void)?

    public override init() {
        super.init()
        center?.delegate = self
    }

    static let findingIDKey = "findingID"

    public func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        guard let id = response.notification.request.content.userInfo[Self.findingIDKey] as? String else { return }
        await MainActor.run { onOpenFinding?(id) }
    }

    /// Show banners even while the app is active (menu bar apps are often frontmost when clicked).
    public func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    private var center: UNUserNotificationCenter? {
        // UNUserNotificationCenter traps outside an app bundle (e.g. `swift run`).
        Bundle.main.bundleIdentifier == nil ? nil : .current()
    }

    public func requestAuthorization() {
        center?.requestAuthorization(options: [.alert, .sound]) { [log] granted, error in
            if let error { log.error("notification authorization failed: \(error.localizedDescription, privacy: .public)") }
            else if !granted { log.notice("notifications not granted") }
        }
    }

    public func status() async -> Status {
        guard let center else { return .unavailable }
        switch await center.notificationSettings().authorizationStatus {
        case .authorized, .provisional, .ephemeral: return .allowed
        case .notDetermined: return .notAsked
        default: return .denied
        }
    }

    /// Opens this app's page in System Settings › Notifications.
    @MainActor
    public func openSystemSettings() {
        let id = Bundle.main.bundleIdentifier ?? ""
        if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(id)") {
            NSWorkspace.shared.open(url)
        }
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
        let guidance = Remediation.for(ruleID: worst.ruleID)
        content.body = "\(guidance.question) \(guidance.urgency.label)."
        content.sound = worst.severity >= .high ? .default : nil
        content.threadIdentifier = "numbat.findings"
        content.userInfo = [Self.findingIDKey: worst.id]
        let request = UNNotificationRequest(identifier: "numbat.\(worst.id)", content: content, trigger: nil)
        try? await center.add(request)
    }
}
