import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct ResumeCommandTests {
    func ompFinding(path: String?) -> Finding {
        var f = makeFinding("f", agent: "omp")
        f.evidence = path.map { [EvidenceRef(localPath: $0)] } ?? []
        return f
    }

    @Test func buildsCdAndResumeWithQuoting() {
        let cmd = ResumeCommand.omp(for: ompFinding(path: "/h/.omp/agent/sessions/p/s.jsonl"), projectPath: "/h/it's here")
        #expect(cmd == #"cd '/h/it'\''s here' && omp --resume '/h/.omp/agent/sessions/p/s.jsonl'"#)
    }

    @Test func omitsCdWithoutProject() {
        #expect(ResumeCommand.omp(for: ompFinding(path: "/s.jsonl"), projectPath: nil) == "omp --resume '/s.jsonl'")
    }

    @Test func onlyForOmpSessionFiles() {
        #expect(ResumeCommand.omp(for: makeFinding("f", agent: "codex"), projectPath: nil) == nil)
        #expect(ResumeCommand.omp(for: ompFinding(path: nil), projectPath: nil) == nil)
    }

    @Test func quotedCommandSurvivesTheShell() throws {
        let tricky = "a b'c$HOME;`x`"
        let out = Process()
        out.executableURL = URL(fileURLWithPath: "/bin/sh")
        out.arguments = ["-c", "printf %s \(ResumeCommand.shellQuote(tricky))"]
        let pipe = Pipe()
        out.standardOutput = pipe
        try out.run()
        out.waitUntilExit()
        #expect(String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) == tricky)
    }

    @Test func commandFileIsExecutableScript() throws {
        let url = try ResumeCommand.writeCommandFile("omp --resume '/s.jsonl'")
        #expect(FileManager.default.isExecutableFile(atPath: url.path))
        #expect(try String(contentsOf: url, encoding: .utf8) == "#!/bin/zsh -l\nomp --resume '/s.jsonl'\n")
    }
}
