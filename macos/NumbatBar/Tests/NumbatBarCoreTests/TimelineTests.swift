import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct TimelineTests {
    static let json = """
    {"schema_version":"0.5.0","sessions":[{"source_agent":"muse-code","session_id":"s1","project_path":"/p","start":"2026-09-03T09:14:17.411474Z","events":[
      {"event_id":"e0","event_type":"session.start","actor":"system","timestamp":"2026-09-03T09:14:17.411474Z"},
      {"event_id":"e1","event_type":"prompt.user","actor":"user","content_preview":"run it"},
      {"event_id":"e2","event_type":"command.exec","actor":"assistant","tool_name":"bash","command":"cat ~/.ssh/id_ed25519"},
      {"event_id":"e3","event_type":"command.result","actor":"tool","tool_name":"bash","exit_code":0},
      {"event_id":"e4","event_type":"file.read","actor":"assistant","tool_name":"read_file","file_path":"app/page.tsx"},
      {"event_id":"e5","event_type":"session.end","actor":"system"}
    ]}]}
    """

    @Test func decodesSessionsAndDetails() throws {
        let timeline = try Timeline.decode(Data(Self.json.utf8))
        let events = try #require(timeline.sessions.first?.events)
        #expect(events.map(\.detail) == ["", "run it", "cat ~/.ssh/id_ed25519", "exit 0", "app/page.tsx", ""])
        #expect(events.first?.timestamp != nil)
    }

    @Test func contextIsClampedToSessionBounds() throws {
        let session = try #require(try Timeline.decode(Data(Self.json.utf8)).sessions.first)
        #expect(session.context(around: ["e2"], before: 4, after: 1)?.map(\.id) == ["e0", "e1", "e2", "e3"])
        #expect(session.context(around: ["e5"], before: 1, after: 3)?.map(\.id) == ["e4", "e5"])
    }

    @Test func contextIsNilWhenCitedEventMissing() throws {
        let session = try #require(try Timeline.decode(Data(Self.json.utf8)).sessions.first)
        #expect(session.context(around: ["nope"]) == nil)
    }
}
