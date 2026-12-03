import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct ProcessRunnerTests {
    @Test func capturesLargeStdoutAndStderrWithoutDeadlock() async throws {
        // 1 MiB on each stream: far beyond the 64 KiB pipe buffer.
        let script = "head -c 1048576 /dev/zero | tr '\\0' a; head -c 1048576 /dev/zero | tr '\\0' b >&2"
        let result = try await ProcessRunner.run("/bin/sh", ["-c", script])
        #expect(result.exitCode == 0)
        #expect(result.stdout.count == 1_048_576)
        #expect(result.stderr.count == 1_048_576)
    }

    @Test func runCheckedSurfacesLastStderrLine() async {
        await #expect(throws: ProcessRunnerError.nonZeroExit(code: 3, stderr: "warn\nboom")) {
            try await ProcessRunner.runChecked("/bin/sh", ["-c", "echo warn >&2; echo boom >&2; exit 3"])
        }
    }

    @Test func missingExecutableIsLaunchFailure() async {
        await #expect {
            try await ProcessRunner.run("/nonexistent/numbat", [])
        } throws: { error in
            if case ProcessRunnerError.launchFailed = error { return true }
            return false
        }
    }

    @Test func cancellationTerminatesChild() async throws {
        let start = Date()
        let task = Task { try await ProcessRunner.run("/bin/sleep", ["30"]) }
        try await Task.sleep(for: .milliseconds(200))
        task.cancel()
        let result = try await task.value
        #expect(result.exitCode != 0)
        #expect(Date().timeIntervalSince(start) < 5)
    }
}
