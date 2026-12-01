import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct TerminalAppTests {
    let script = URL(fileURLWithPath: "/tmp/numbat resume.command")

    @Test func ghosttyRunsScriptInNewInstance() {
        #expect(TerminalApp.ghostty.openArguments(script: script) == ["-na", "Ghostty.app", "--args", "-e", "/tmp/numbat resume.command"])
    }

    @Test func terminalOpensScriptFile() {
        #expect(TerminalApp.terminal.openArguments(script: script) == ["-a", "Terminal", "/tmp/numbat resume.command"])
    }

    @Test func resolvePrefersChoiceThenFirstInstalled() {
        #expect(TerminalApp.resolve(preferred: .terminal) { _ in true } == .terminal)
        #expect(TerminalApp.resolve(preferred: nil) { _ in true } == .ghostty)
        #expect(TerminalApp.resolve(preferred: .ghostty) { $0 == .terminal } == .terminal)
        #expect(TerminalApp.resolve(preferred: nil) { _ in false } == .terminal)
    }
}
