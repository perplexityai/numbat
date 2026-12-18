import Foundation
import Observation
import os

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
    public private(set) var agents: [AgentStatus] = []
    public private(set) var lastScanAt: Date?
    public private(set) var acknowledgedIDs: Set<String>
    public private(set) var mutedRuleIDs: Set<String>
    /// Findings that arrived since launch and are not yet reviewed; highlighted in the list.
    public private(set) var newIDs: Set<String> = []
    /// Agents whose hook install/uninstall is in flight.
    public private(set) var hookChangesInFlight: Set<String> = []
    public private(set) var hookError: String?
    /// Problems from the last scan that did not stop it, such as omp being unreadable.
    public private(set) var scanWarnings: [String] = []

    private var scannedFindings: [Finding] = []
    private var liveFindings: [Finding] = []
    private var liveTails: [RecordFileTail]
    private var hasReadLiveHistory = false

    public let preferences: Preferences
    /// Sources each scan covers (`standard`, plus `omp` when detected).
    private let scanSources: Set<String>
    private let makeService: @Sendable (Preferences) -> NumbatService
    private let notifier: FindingNotifier?
    private let now: @Sendable () -> Date
    private var scheduler: Task<Void, Never>?
    private var livePoller: Task<Void, Never>?

    public init(
        preferences: Preferences,
        notifier: FindingNotifier? = nil,
        scansOmp: Bool = false,
        liveTails: [RecordFileTail] = [],
        now: @escaping @Sendable () -> Date = Date.init,
        makeService: @escaping @Sendable (Preferences) -> NumbatService
    ) {
        self.preferences = preferences
        self.notifier = notifier
        self.scanSources = scansOmp ? ["standard", "omp"] : ["standard"]
        self.liveTails = liveTails
        self.now = now
        self.makeService = makeService
        self.acknowledgedIDs = preferences.acknowledgedIDs
        self.mutedRuleIDs = preferences.mutedRuleIDs
    }

    // MARK: Derived state

    /// Scan results plus live hook findings the scan has not (yet) reproduced.
    public var findings: [Finding] {
        let scannedIDs = Set(scannedFindings.map(\.id))
        return scannedFindings + liveFindings.filter { !scannedIDs.contains($0.id) }
    }

    /// Findings that still need a decision: neither reviewed nor from a muted rule.
    public var activeFindings: [Finding] {
        findings.filter { !acknowledgedIDs.contains($0.id) && !mutedRuleIDs.contains($0.ruleID) }
    }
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
        Self.log.info("refresh started")
        phase = .scanning
        let service = makeService(preferences)
        // Agent coverage is quick; publish it without waiting for the (possibly minutes-long) scan.
        let agentsTask = Task { [weak self] in
            if let list = try? await service.agents() { self?.agents = list }
        }
        do {
            let result = try await service.scan()
            scannedFindings = result.findings
            scanWarnings = result.warnings
            lastScanAt = now()
            phase = .idle
            await recordNewFindings(result.findings, completedSources: scanSources.subtracting(result.failedSources))
        } catch {
            phase = .failed(error.localizedDescription)
        }
        await agentsTask.value
    }

    /// Scan sources whose history has been absorbed. A source scanned for the first time (first
    /// launch, or omp appearing later) is a baseline: its findings are recorded, not announced.
    static func scanSource(of finding: Finding) -> String {
        finding.sourceAgent == OmpInstall.sourceAgent ? "omp" : "standard"
    }

    /// `completedSources` excludes sources that failed this scan: baselining a source that was
    /// not actually read would make its whole history look new once it succeeds.
    private func recordNewFindings(_ scanned: [Finding], completedSources: Set<String>) async {
        let seen = preferences.seenIDs
        let baselined = preferences.baselinedSources
        let fresh = scanned.filter { !seen.contains($0.id) && baselined.contains(Self.scanSource(of: $0)) }
        preferences.seenIDs = seen.union(scanned.map(\.id))
        preferences.baselinedSources = baselined.union(completedSources)
        await announce(fresh)
    }

    private func announce(_ fresh: [Finding]) async {
        let unreviewed = fresh.filter { !acknowledgedIDs.contains($0.id) && !mutedRuleIDs.contains($0.ruleID) }
        newIDs.formUnion(unreviewed.map(\.id))
        guard let threshold = preferences.notifyThreshold, let notifier else { return }
        let alerts = unreviewed.filter { $0.severity >= threshold }
        if !alerts.isEmpty { await notifier.notify(alerts) }
    }

    /// Reads records appended by live hooks. The first read after launch is history and only
    /// marks findings as seen; later reads announce unseen findings immediately.
    public func pollLiveRecords() async {
        var arrived: [Finding] = []
        for index in liveTails.indices {
            arrived += liveTails[index].readNew()
        }
        let isHistory = !hasReadLiveHistory
        hasReadLiveHistory = true
        guard !arrived.isEmpty else { return }
        let known = Set(liveFindings.map(\.id))
        liveFindings += arrived.filter { !known.contains($0.id) }
        let seen = preferences.seenIDs
        preferences.seenIDs = seen.union(arrived.map(\.id))
        if !isHistory { await announce(arrived.filter { !seen.contains($0.id) }) }
    }

    /// Scans now and then every `preferences.scanIntervalMinutes`, and polls live hook records
    /// every few seconds. Calling again restarts the schedule.
    static let log = Logger(subsystem: "ai.perplexity.numbat.bar", category: "store")

    public func startScheduling(livePollInterval: Duration = .seconds(3)) {
        stopScheduling()
        Self.log.info("scheduling scans every \(self.preferences.scanIntervalMinutes) min")
        scheduler = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else {
                    Self.log.info("scheduler stopped: store released")
                    return
                }
                await self.refresh()
                let minutes = self.preferences.scanIntervalMinutes
                try? await Task.sleep(for: .seconds(minutes * 60))
            }
        }
        guard !liveTails.isEmpty else { return }
        livePoller = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.pollLiveRecords()
                try? await Task.sleep(for: livePollInterval)
            }
        }
    }

    public func stopScheduling() {
        scheduler?.cancel()
        scheduler = nil
        livePoller?.cancel()
        livePoller = nil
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

    public func mute(rule ruleID: String) {
        mutedRuleIDs.insert(ruleID)
        newIDs.subtract(findings.filter { $0.ruleID == ruleID }.map(\.id))
        preferences.mutedRuleIDs = mutedRuleIDs
    }

    public func unmute(rule ruleID: String) {
        mutedRuleIDs.remove(ruleID)
        preferences.mutedRuleIDs = mutedRuleIDs
    }

    // MARK: Live hooks

    /// Installs or removes numbat hooks for `agent`. In-flight changes are keyed by the agent row,
    /// since omp and Pi share numbat's `pi` integration.
    public func setHooks(installed: Bool, agent: AgentStatus) async {
        guard agent.cliName != nil, !hookChangesInFlight.contains(agent.id) else { return }
        hookChangesInFlight.insert(agent.id)
        hookError = nil
        let service = makeService(preferences)
        do {
            if installed {
                try await service.installHooks(agent)
            } else {
                try await service.uninstallHooks(agent)
            }
            agents = try await service.agents()
        } catch {
            hookError = "\(agent.agent): \(error.localizedDescription)"
        }
        hookChangesInFlight.remove(agent.id)
    }

    /// Reinstalls every wired agent's hooks so they call the stable CLI copy. Hooks installed by
    /// an earlier build (or from a CLI inside the app bundle) break silently when that binary moves.
    public func repairHooks() async {
        let wired = agents.filter { $0.liveState == .wired && $0.cliName != nil }
        guard !wired.isEmpty else { return }
        hookChangesInFlight.formUnion(wired.map(\.id))
        hookError = nil
        let service = makeService(preferences)
        var failures: [String] = []
        for agent in wired {
            do {
                try await service.installHooks(agent)
            } catch {
                failures.append("\(agent.agent): \(error.localizedDescription)")
            }
        }
        if let list = try? await service.agents() { agents = list }
        hookError = failures.isEmpty ? nil : failures.joined(separator: "\n")
        hookChangesInFlight.subtract(wired.map(\.id))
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
