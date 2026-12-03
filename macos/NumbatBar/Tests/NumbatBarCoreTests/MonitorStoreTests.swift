import Foundation
import Testing
@testable import NumbatBarCore

final class FakeService: NumbatService, @unchecked Sendable {
    var scanResults: [Result<[Finding], Error>] = []
    var agentList: [AgentStatus] = []
    var hookCalls: [String] = []
    var timelineResult = Timeline(sessions: [])
    private(set) var scans = 0

    /// Sources reported as failed by every scan (e.g. ["omp"]).
    var failedSources: Set<String> = []

    func scan() async throws -> ScanResult {
        scans += 1
        let findings = try scanResults.isEmpty ? [] : scanResults.removeFirst().get()
        return ScanResult(findings: findings, warnings: failedSources.map { "\($0) failed" }, failedSources: failedSources)
    }
    func agents() async throws -> [AgentStatus] { agentList }
    func timeline(artifactPath: String) async throws -> Timeline { timelineResult }
    func installHooks(_ agent: AgentStatus) async throws {
        hookCalls.append("install \(agent.agent)")
        agentList = agentList.map { var a = $0; if a.id == agent.id { a.wired = "yes" }; return a }
    }
    func uninstallHooks(_ agent: AgentStatus) async throws { hookCalls.append("uninstall \(agent.agent)") }
    func version() async throws -> String { "test" }
}

actor RecordingNotifier: FindingNotifier {
    var batches: [[String]] = []
    func notify(_ findings: [Finding]) async { batches.append(findings.map(\.id)) }
}

struct ScanFailure: LocalizedError { var errorDescription: String? { "scan blew up" } }

@MainActor
@Suite struct MonitorStoreTests {
    let service = FakeService()
    let notifier = RecordingNotifier()
    let prefs = Preferences(defaults: makeDefaults())

    func makeStore(liveTails: [RecordFileTail] = []) -> MonitorStore {
        let service = service
        return MonitorStore(preferences: prefs, notifier: notifier, liveTails: liveTails) { _ in service }
    }

    func liveFile(_ ids: [String]) throws -> String {
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("live-\(UUID().uuidString).ndjson").path
        try appendLive(ids, to: path)
        return path
    }

    func appendLive(_ ids: [String], to path: String) throws {
        let lines = ids.map { #"{"record_type":"finding","finding_id":"\#($0)","rule_id":"r","severity":"high","source_agent":"pi"}"# + "\n" }.joined()
        if !FileManager.default.fileExists(atPath: path) { FileManager.default.createFile(atPath: path, contents: nil) }
        let handle = try #require(FileHandle(forWritingAtPath: path))
        try handle.seekToEnd()
        handle.write(Data(lines.utf8))
        try handle.close()
    }

    @Test func liveHistoryIsShownButNotAnnounced() async throws {
        let store = makeStore(liveTails: [RecordFileTail(path: try liveFile(["old"]), sourceAgentOverride: "omp")])
        await store.pollLiveRecords()
        #expect(store.findings.map(\.id) == ["old"])
        #expect(store.findings.first?.sourceAgent == "omp")
        #expect(store.newIDs.isEmpty)
        #expect(await notifier.batches.isEmpty)
    }

    @Test func liveFindingsAfterLaunchAreAnnouncedImmediately() async throws {
        let path = try liveFile([])
        let store = makeStore(liveTails: [RecordFileTail(path: path)])
        await store.pollLiveRecords()
        try appendLive(["fresh"], to: path)
        await store.pollLiveRecords()
        #expect(store.newIDs == ["fresh"])
        #expect(await notifier.batches == [["fresh"]])
    }

    @Test func scanReproducingALiveFindingDoesNotDuplicateOrReannounce() async throws {
        let path = try liveFile([])
        let store = makeStore(liveTails: [RecordFileTail(path: path)])
        await store.refresh()
        await store.pollLiveRecords()
        try appendLive(["x"], to: path)
        await store.pollLiveRecords()
        service.scanResults = [.success([makeFinding("x", severity: .high)])]
        await store.refresh()
        #expect(store.findings.map(\.id) == ["x"])
        #expect(await notifier.batches == [["x"]])
    }

    @Test func ompHistoryAppearingLaterIsBaselineNotNews() async {
        let service = service
        service.scanResults = [.success([makeFinding("a")])]
        await MonitorStore(preferences: prefs, notifier: notifier) { _ in service }.refresh()

        // omp gets installed: its first scan brings old history plus a new standard finding.
        service.scanResults = [
            .success([makeFinding("a"), makeFinding("old-omp", severity: .critical, agent: "omp"), makeFinding("b", severity: .high)]),
            .success([makeFinding("a"), makeFinding("old-omp", agent: "omp"), makeFinding("b"), makeFinding("new-omp", severity: .high, agent: "omp")]),
        ]
        let withOmp = MonitorStore(preferences: prefs, notifier: notifier, scansOmp: true) { _ in service }
        await withOmp.refresh()
        #expect(withOmp.newIDs == ["b"])
        await withOmp.refresh()
        #expect(withOmp.newIDs == ["b", "new-omp"])
        #expect(await notifier.batches == [["b"], ["new-omp"]])
    }

    @Test func firstScanIsBaselineAndDoesNotNotify() async {
        service.scanResults = [.success([makeFinding("a", severity: .critical)])]
        let store = makeStore()
        await store.refresh()
        #expect(store.findings.count == 1)
        #expect(store.newIDs.isEmpty)
        #expect(await notifier.batches.isEmpty)
        #expect(prefs.baselinedSources == ["standard"])
    }

    @Test func laterScansNotifyNewFindingsAtOrAboveThreshold() async {
        prefs.notifyThreshold = .high
        service.scanResults = [
            .success([makeFinding("a")]),
            .success([makeFinding("a"), makeFinding("b", severity: .high), makeFinding("c", severity: .low)]),
        ]
        let store = makeStore()
        await store.refresh()
        await store.refresh()
        #expect(store.newIDs == ["b", "c"])
        #expect(await notifier.batches == [["b"]])
    }

    @Test func notificationsOffStillTracksNewFindings() async {
        prefs.notifyThreshold = nil
        service.scanResults = [.success([]), .success([makeFinding("x", severity: .critical)])]
        let store = makeStore()
        await store.refresh()
        await store.refresh()
        #expect(store.newIDs == ["x"])
        #expect(await notifier.batches.isEmpty)
    }

    @Test func baselineSurvivesRelaunch() async {
        service.scanResults = [.success([makeFinding("a", severity: .high)])]
        await makeStore().refresh()
        service.scanResults = [.success([makeFinding("a", severity: .high), makeFinding("b", severity: .high)])]
        let relaunched = makeStore()
        await relaunched.refresh()
        #expect(relaunched.newIDs == ["b"])
        #expect(await notifier.batches == [["b"]])
    }

    @Test func failedOmpScanIsNotBaselinedAndWarns() async {
        let service = service
        service.failedSources = ["omp"]
        service.scanResults = [.success([makeFinding("a")])]
        let store = MonitorStore(preferences: prefs, notifier: notifier, scansOmp: true) { _ in service }
        await store.refresh()
        #expect(store.scanWarnings == ["omp failed"])
        #expect(prefs.baselinedSources == ["standard"])

        // omp recovers and its whole history shows up: that is a baseline, not news.
        service.failedSources = []
        service.scanResults = [.success([makeFinding("a"), makeFinding("old-omp", severity: .critical, agent: "omp")])]
        await store.refresh()
        #expect(store.scanWarnings.isEmpty)
        #expect(store.newIDs.isEmpty)
        #expect(await notifier.batches.isEmpty)
    }

    @Test func failureKeepsPreviousFindings() async {
        service.scanResults = [.success([makeFinding("a")]), .failure(ScanFailure())]
        let store = makeStore()
        await store.refresh()
        await store.refresh()
        #expect(store.findings.map(\.id) == ["a"])
        #expect(store.errorMessage == "scan blew up")
    }

    @Test func acknowledgementHidesFindingsAndPersists() async {
        service.scanResults = [.success([makeFinding("a", severity: .high), makeFinding("b")])]
        let store = makeStore()
        await store.refresh()
        store.acknowledge(["a"])
        #expect(store.activeFindings.map(\.id) == ["b"])
        #expect(store.summary.highest == .low)
        #expect(makeStore().acknowledgedIDs == ["a"])
        store.unacknowledge(["a"])
        #expect(store.summary.highest == .high)
    }

    @Test func mutedRuleHidesAndSilencesFutureFindings() async {
        service.scanResults = [
            .success([makeFinding("a", rule: "tamper.guardrails_off"), makeFinding("b", rule: "secrets.x", severity: .high)]),
            .success([makeFinding("a", rule: "tamper.guardrails_off"), makeFinding("b", rule: "secrets.x", severity: .high),
                      makeFinding("c", rule: "tamper.guardrails_off", severity: .critical)]),
        ]
        let store = makeStore()
        await store.refresh()
        store.mute(rule: "tamper.guardrails_off")
        #expect(store.activeFindings.map(\.id) == ["b"])
        await store.refresh()
        #expect(await notifier.batches.isEmpty)
        #expect(makeStore().mutedRuleIDs == ["tamper.guardrails_off"])
        store.unmute(rule: "tamper.guardrails_off")
        #expect(Set(store.activeFindings.map(\.id)) == ["a", "b", "c"])
    }

    @Test func acknowledgedFindingsAreNotNotified() async {
        service.scanResults = [.success([]), .success([makeFinding("a", severity: .critical)])]
        let store = makeStore()
        await store.refresh()
        store.acknowledge(["a"])
        await store.refresh()
        #expect(await notifier.batches.isEmpty)
    }

    @Test func repairReinstallsOnlyWiredAgents() async {
        func row(_ name: String, wired: String) -> AgentStatus {
            AgentStatus(agent: name, hook: "hooks", wired: wired, setupHint: "install: numbat hook install --agent \(name.lowercased())")
        }
        service.agentList = [row("Codex", wired: "yes"), row("Claude", wired: "no"), row("omp", wired: "yes")]
        let store = makeStore()
        await store.refresh()
        await store.repairHooks()
        #expect(service.hookCalls == ["install Codex", "install omp"])
        #expect(store.hookChangesInFlight.isEmpty)
        #expect(store.hookError == nil)
    }

    @Test func installingHooksRefreshesAgents() async {
        service.agentList = [AgentStatus(agent: "Codex", hook: "hooks", wired: "no", setupHint: "install: numbat hook install --agent codex")]
        let store = makeStore()
        await store.refresh()
        await store.setHooks(installed: true, agent: store.agents[0])
        #expect(service.hookCalls == ["install Codex"])
        #expect(store.agents.first?.liveState == .wired)
        #expect(store.hookChangesInFlight.isEmpty)
    }

    @Test func timelinePrefersSessionContainingCitedEvent() async throws {
        service.timelineResult = Timeline(sessions: [
            TimelineSession(sessionID: "other", events: [TimelineEvent(eventID: "x", eventType: "session.start")]),
            TimelineSession(sessionID: "mine", events: [TimelineEvent(eventID: "cited", eventType: "file.read")]),
        ])
        var finding = makeFinding("f")
        finding.evidence = [EvidenceRef(localPath: "/s.jsonl")]
        finding.citedEventIDs = ["cited"]
        #expect(try await makeStore().timeline(for: finding)?.sessionID == "mine")
        finding.evidence = []
        #expect(try await makeStore().timeline(for: finding) == nil)
    }
}
