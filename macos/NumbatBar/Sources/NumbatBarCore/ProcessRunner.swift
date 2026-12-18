import Foundation

public struct ProcessResult: Sendable {
    public var exitCode: Int32
    public var stdout: Data
    public var stderr: Data

    public var stderrText: String {
        String(decoding: stderr, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

public enum ProcessRunnerError: Error, LocalizedError, Equatable {
    case launchFailed(String)
    case nonZeroExit(code: Int32, stderr: String)

    public var errorDescription: String? {
        switch self {
        case .launchFailed(let message):
            "Could not start numbat: \(message)"
        case .nonZeroExit(let code, let stderr):
            stderr.isEmpty ? "numbat exited with status \(code)" : "numbat exited with status \(code): \(stderr.split(separator: "\n").last ?? "")"
        }
    }
}

/// Runs a subprocess off the main thread, draining stdout and stderr concurrently so a chatty
/// stderr (numbat writes diagnostics there) can never fill its pipe and deadlock the child.
/// Cancelling the calling task terminates the child.
public enum ProcessRunner {
    /// `environment` entries are added to (and override) the inherited environment.
    public static func run(_ executable: String, _ arguments: [String], environment: [String: String] = [:]) async throws -> ProcessResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        if !environment.isEmpty {
            process.environment = ProcessInfo.processInfo.environment.merging(environment) { _, new in new }
        }
        let out = Pipe()
        let err = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = FileHandle.nullDevice

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<ProcessResult, Error>) in
                let group = DispatchGroup()
                nonisolated(unsafe) var stdout = Data()
                nonisolated(unsafe) var stderr = Data()
                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    stdout = out.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }
                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    stderr = err.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }
                process.terminationHandler = { proc in
                    group.notify(queue: .global()) {
                        continuation.resume(returning: ProcessResult(exitCode: proc.terminationStatus, stdout: stdout, stderr: stderr))
                    }
                }
                do {
                    try process.run()
                } catch {
                    process.terminationHandler = nil
                    try? out.fileHandleForWriting.close()
                    try? err.fileHandleForWriting.close()
                    continuation.resume(throwing: ProcessRunnerError.launchFailed(error.localizedDescription))
                }
            }
        } onCancel: {
            if process.isRunning { process.terminate() }
        }
    }

    /// Like `run`, but throws when the process exits non-zero.
    public static func runChecked(_ executable: String, _ arguments: [String], environment: [String: String] = [:]) async throws -> ProcessResult {
        let result = try await run(executable, arguments, environment: environment)
        guard result.exitCode == 0 else {
            throw ProcessRunnerError.nonZeroExit(code: result.exitCode, stderr: result.stderrText)
        }
        return result
    }
}
