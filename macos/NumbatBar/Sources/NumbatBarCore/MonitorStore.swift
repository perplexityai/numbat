import Foundation
import Observation

/// Delivers user-visible alerts for newly detected findings.
public protocol FindingNotifier: Sendable {
    func notify(_ findings: [Finding]) async
}

/// App state: the latest scan, agent coverage, and the user's triage decisions.
@MainActor
@Observable
public final class MonitorStore {
    public enum Phase: Equatable {
        case idle
        case scanning
        case failed(String)
    }

    public private(set) var phase: Phase = .idle
    public private(set) var findings: [Finding] = []
    public private(set) var agents: [AgentStatus] = []
    public private(set) var lastScanAt: Date?
    public private(set) var acknowledgedIDs: Set<String>
    /// Findings first seen in the most recent scan; highlighted in the list.
    public private(set) var newIDs: Set<String> = []
    /// Agents whose hook install/uninstall is in flight.
    public private(set) var hookChangesInFlight: Set<String> = []
    public private(set) var hookError: String?

    public let preferences: Preferences
    private let makeService: @Sendable (Preferences) -> NumbatService
    private let notifier: FindingNotifier?
    private let now: @Sendable () -> Date
    private var scheduler: Task<Void, Never>?

    public init(
        preferences: Preferences,
        notifier: FindingNotifier? = nil,
        now: @escaping @Sendable () -> Date = Date.init,
        makeService: @escaping @Sendable (Preferences) -> NumbatService
    ) {
        self.preferences = preferences
        self.notifier = notifier
        self.now = now
        self.makeService = makeService
        self.acknowledgedIDs = preferences.acknowledgedIDs
    }

    // MARK: Derived state

    public var activeFindings: [Finding] { findings.filter { !acknowledgedIDs.contains($0.id) } }
    public var summary: FindingSummary { FindingSummary(findings: activeFindings) }
    public var isScanning: Bool { phase == .scanning }

    public var errorMessage: String? {
        if case .failed(let message) = phase { return message }
        return nil
    }

    // MARK: Scanning

    /// Runs one scan. New findings are notified only after the first scan has established a baseline,
    /// so historical activity does not produce a burst of alerts on first launch.
    public func refresh() async {
        guard phase != .scanning else { return }
        phase = .scanning
        let service = makeService(preferences)
        async let agentsResult = Result { try await service.agents() }
        do {
            let scanned = try await service.scan()
            findings = scanned
            lastScanAt = now()
            phase = .idle
            await recordNewFindings(scanned)
        } catch {
            phase = .failed(error.localizedDescription)
        }
        if case .success(let list) = await agentsResult {
            agents = list
        }
    }

    private func recordNewFindings(_ scanned: [Finding]) async {
        let seen = preferences.seenIDs
        let fresh = scanned.filter { !seen.contains($0.id) }
        let isBaseline = !preferences.hasCompletedFirstScan
        newIDs = isBaseline ? [] : Set(fresh.map(\.id))
        preferences.seenIDs = seen.union(scanned.map(\.id))
        preferences.hasCompletedFirstScan = true
        guard !isBaseline, let threshold = preferences.notifyThreshold, let notifier else { return }
        let alerts = fresh.filter { $0.severity >= threshold && !acknowledgedIDs.contains($0.id) }
        if !alerts.isEmpty { await notifier.notify(alerts) }
    }

    /// Scans now and then every `preferences.scanIntervalMinutes`. Calling again restarts the schedule.
    public func startScheduling() {
        scheduler?.cancel()
        scheduler = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.refresh()
                let minutes = self.preferences.scanIntervalMinutes
                try? await Task.sleep(for: .seconds(minutes * 60))
            }
        }
    }

    public func stopScheduling() {
        scheduler?.cancel()
        scheduler = nil
    }

    // MARK: Triage

    public func acknowledge(_ ids: some Sequence<String>) {
        acknowledgedIDs.formUnion(ids)
        newIDs.subtract(acknowledgedIDs)
        preferences.acknowledgedIDs = acknowledgedIDs
    }

    public func unacknowledge(_ ids: some Sequence<String>) {
        acknowledgedIDs.subtract(ids)
        preferences.acknowledgedIDs = acknowledgedIDs
    }

    public func acknowledgeAll() {
        acknowledge(findings.map(\.id))
    }

    public func isAcknowledged(_ finding: Finding) -> Bool {
        acknowledgedIDs.contains(finding.id)
    }

    // MARK: Live hooks

    public func setHooks(installed: Bool, agent: AgentStatus) async {
        guard let name = agent.cliName, !hookChangesInFlight.contains(name) else { return }
        hookChangesInFlight.insert(name)
        hookError = nil
        let service = makeService(preferences)
        do {
            if installed {
                try await service.installHooks(agent: name)
            } else {
                try await service.uninstallHooks(agent: name)
            }
            agents = try await service.agents()
        } catch {
            hookError = "\(agent.agent): \(error.localizedDescription)"
        }
        hookChangesInFlight.remove(name)
    }

    // MARK: Investigation

    /// The session timeline containing `finding`, read from its first evidence file.
    public func timeline(for finding: Finding) async throws -> TimelineSession? {
        guard let path = finding.evidence.first?.localPath else { return nil }
        let timeline = try await makeService(preferences).timeline(artifactPath: path)
        return timeline.sessions.first { session in
            session.events.contains { finding.citedEventIDs.contains($0.eventID) }
        } ?? timeline.sessions.first { $0.sessionID == finding.sessionID } ?? timeline.sessions.first
    }
}
