import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct NDJSONTests {
    static let stream = """
    {"record_type":"event","event_id":"e1","timestamp":"2026-11-27T14:54:41.967Z"}
    {"cited_event_ids":["claude-1"],"confidence":"high","detected_at":"2026-12-01T16:49:57.752311Z","evidence_refs":[{"artifact_type":"claude_jsonl","local_path":"/tmp/s.jsonl","line":4,"json_pointer":"/permissionMode"}],"finding_id":"fnd-1","observed_content_preview":"auto","record_type":"finding","rule_id":"tamper.guardrails_off","rule_version":"1.1","session_id":"s1","severity":"low","source_agent":"claude-code","source_type":"artifact","tags":["agent_permission_mode"],"timestamp":"2026-11-27T14:54:41.967Z","title":"Session used a reduced-approval permission mode"}
    not json at all
    {"record_type":"finding","finding_id":"fnd-2","rule_id":"secrets.read_private_key","severity":"critical","detected_at":"2026-12-01T16:49:57Z"}
    {"record_type":"finding","rule_id":"missing.id"}
    {"artifacts_scanned":3,"record_type":"scan_summary","status":"complete"}

    """

    @Test func decodesOnlyWellFormedFindings() {
        let findings = NDJSON.findings(in: Data(Self.stream.utf8))
        #expect(findings.map(\.id) == ["fnd-1", "fnd-2"])
    }

    @Test func decodesFindingFields() throws {
        let finding = try #require(NDJSON.findings(in: Data(Self.stream.utf8)).first)
        #expect(finding.severity == .low)
        #expect(finding.sourceAgent == "claude-code")
        #expect(finding.evidence.first?.localPath == "/tmp/s.jsonl")
        #expect(finding.citedEventIDs == ["claude-1"])
        #expect(finding.evidence.first?.line == 4)
        #expect(finding.occurredAt == NDJSON.parseDate("2026-11-27T14:54:41.967Z"))
    }

    @Test func missingTitleFallsBackToRuleID() throws {
        let finding = try #require(NDJSON.findings(in: Data(Self.stream.utf8)).last)
        #expect(finding.title == "secrets.read_private_key")
        #expect(finding.occurredAt == finding.detectedAt)
    }

    @Test func gistPrefersCommandAndCollapsesWhitespace() {
        var finding = makeFinding("f")
        #expect(finding.gist == nil)
        finding.contentPreview = "auto"
        #expect(finding.gist == "auto")
        finding.observedCommand = "cat \\\n  ~/.ssh/id_ed25519\n| head"
        #expect(finding.gist == "cat \\ ~/.ssh/id_ed25519 | head")
        finding.observedCommand = "  \n "
        #expect(finding.gist == "auto")
    }

    @Test(arguments: [
        "2026-12-01T16:49:57Z",
        "2026-12-01T16:49:57.7Z",
        "2026-12-01T16:49:57.752311Z",
        "2026-12-01T16:49:57.752311123+00:00",
    ])
    func parsesVariableFractionPrecision(_ raw: String) throws {
        let date = try #require(NDJSON.parseDate(raw))
        let whole = try #require(NDJSON.parseDate("2026-12-01T16:49:57Z"))
        #expect(date.timeIntervalSince(whole) >= 0)
        #expect(date.timeIntervalSince(whole) < 1)
    }
}
