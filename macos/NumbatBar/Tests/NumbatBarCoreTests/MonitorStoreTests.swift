import Foundation
import Testing
@testable import NumbatBarCore

final class FakeService: NumbatService, @unchecked Sendable {
    var scanResults: [Result<[Finding], Error>] = []
    var agentList: [AgentStatus] = []
    var hookCalls: [String] = []
    var timelineResult = Timeline(sessions: [])
    private(set) var scans = 0

    func scan() async throws -> [Finding] {
        scans += 1
        return try scanResults.isEmpty ? [] : scanResults.removeFirst().get()
    }
    func agents() async throws -> [AgentStatus] { agentList }
    func timeline(artifactPath: String) async throws -> Timeline { timelineResult }
    func installHooks(agent: String) async throws {
        hookCalls.append("install \(agent)")
        agentList = agentList.map { var a = $0; if a.cliName == agent { a.wired = "yes" }; return a }
    }
    func uninstallHooks(agent: String) async throws { hookCalls.append("uninstall \(agent)") }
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

    func makeStore() -> MonitorStore {
        let service = service
        return MonitorStore(preferences: prefs, notifier: notifier) { _ in service }
    }

    @Test func firstScanIsBaselineAndDoesNotNotify() async {
        service.scanResults = [.success([makeFinding("a", severity: .critical)])]
        let store = makeStore()
        await store.refresh()
        #expect(store.findings.count == 1)
        #expect(store.newIDs.isEmpty)
        #expect(await notifier.batches.isEmpty)
        #expect(prefs.hasCompletedFirstScan)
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

    @Test func acknowledgedFindingsAreNotNotified() async {
        service.scanResults = [.success([]), .success([makeFinding("a", severity: .critical)])]
        let store = makeStore()
        await store.refresh()
        store.acknowledge(["a"])
        await store.refresh()
        #expect(await notifier.batches.isEmpty)
    }

    @Test func installingHooksRefreshesAgents() async {
        service.agentList = [AgentStatus(agent: "Codex", hook: "hooks", wired: "no", setupHint: "install: numbat hook install --agent codex")]
        let store = makeStore()
        await store.refresh()
        await store.setHooks(installed: true, agent: store.agents[0])
        #expect(service.hookCalls == ["install codex"])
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
