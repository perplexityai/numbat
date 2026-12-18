import CryptoKit
import Foundation
import os

/// The numbat operations the menu bar needs. A protocol so the store can be tested without the CLI.
public protocol NumbatService: Sendable {
    func scan() async throws -> ScanResult
    func agents() async throws -> [AgentStatus]
    func timeline(artifactPath: String) async throws -> Timeline
    func installHooks(_ agent: AgentStatus) async throws
    func uninstallHooks(_ agent: AgentStatus) async throws
    func version() async throws -> String
}

/// One scan's findings plus problems that did not stop it (e.g. omp unreadable).
public struct ScanResult: Sendable {
    public var findings: [Finding]
    public var warnings: [String]
    /// Scan sources (`omp`) that failed; their history must not be marked as baselined.
    public var failedSources: Set<String>

    public init(findings: [Finding], warnings: [String] = [], failedSources: Set<String> = []) {
        self.findings = findings
        self.warnings = warnings
        self.failedSources = failedSources
    }
}

public enum NumbatClientError: Error, LocalizedError, Equatable {
    case binaryNotFound
    case agentNotHookable(String)

    public var errorDescription: String? {
        switch self {
        case .binaryNotFound:
            "numbat CLI not found. Install it with `go install github.com/perplexityai/numbat/cmd/numbat@latest` or set its path in Settings."
        case .agentNotHookable(let agent):
            "\(agent) has no numbat live integration."
        }
    }
}

/// Where live hooks write records. The app tails these files.
public enum LiveRecordFiles {
    public static func standard(homeDirectory: String = NSHomeDirectory()) -> String {
        "\(homeDirectory)/.numbat/records.ndjson"
    }

    /// omp hooks report as `pi`; a separate file keeps them distinguishable from real Pi.
    public static func omp(homeDirectory: String = NSHomeDirectory()) -> String {
        "\(homeDirectory)/.numbat/omp-records.ndjson"
    }
}

/// Talks to the real `numbat` binary. Every command used here is read-only except hook install/uninstall,
/// which the user triggers explicitly.
public struct NumbatClient: NumbatService {
    public var binaryPath: String?
    public var omp: OmpInstall?
    /// Shared across scans so omp rescans only read changed session files. Nil means always full.
    public var ompCache: IncrementalScanCache?
    public var homeDirectory: String

    /// Files per `numbat scan --path …` invocation, keeping argv well under ARG_MAX.
    static let pathBatchSize = 200

    public init(binaryPath: String?, omp: OmpInstall? = nil, ompCache: IncrementalScanCache? = nil, homeDirectory: String = NSHomeDirectory()) {
        self.binaryPath = binaryPath
        self.omp = omp
        self.ompCache = ompCache
        self.homeDirectory = homeDirectory
    }

    private func run(_ arguments: [String], environment: [String: String] = [:], executable: String? = nil) async throws -> ProcessResult {
        guard let binary = executable ?? binaryPath else { throw NumbatClientError.binaryNotFound }
        return try await ProcessRunner.runChecked(binary, arguments, environment: environment)
    }

    /// Refreshes the stable CLI copy and returns it; hooks run whatever path installed them.
    private func hookBinary() throws -> String {
        guard let binaryPath else { throw NumbatClientError.binaryNotFound }
        let stable = StableCLI.path(homeDirectory: homeDirectory)
        try StableCLI.sync(from: binaryPath, to: stable)
        return stable
    }

    /// Scans numbat's default agent locations and, when present, omp's session store, concurrently.
    /// The default scan failing fails the whole scan; an omp failure only adds a warning, so one
    /// unreadable omp session never hides every other agent's findings.
    public func scan() async throws -> ScanResult {
        let clock = ContinuousClock()
        let start = clock.now
        defer { Self.log.info("scan finished in \(clock.now - start, privacy: .public)") }
        async let standard = run(["scan", "--emit", "findings"])
        async let ompScan = scanOmpCapturingErrors()
        var findings = NDJSON.findings(in: try await standard.stdout)
        var warnings: [String] = []
        var failedSources: Set<String> = []
        let ompFindings: [Finding]
        switch await ompScan {
        case .success(let scanned):
            ompFindings = scanned
        case .failure(let error):
            Self.log.error("omp scan failed: \(error.localizedDescription, privacy: .public)")
            warnings.append("omp sessions could not be scanned: \(error.localizedDescription)")
            failedSources.insert("omp")
            // Keep the last good omp results rather than dropping them.
            ompFindings = await ompCache?.findings ?? []
        }
        let known = Set(findings.map(\.id))
        findings += ompFindings.filter { !known.contains($0.id) }
        return ScanResult(findings: findings, warnings: warnings, failedSources: failedSources)
    }

    /// `Result`'s async catching initializer is missing from older Swift toolchains (CI's included).
    private func scanOmpCapturingErrors() async -> Result<[Finding], Error> {
        do {
            return .success(try await scanOmp())
        } catch {
            return .failure(error)
        }
    }

    private func scanOmp() async throws -> [Finding] {
        guard let omp else { return [] }
        guard let ompCache, let binaryPath else { return try await fullOmpScan(omp) }
        let clock = ContinuousClock()
        let start = clock.now
        let files = IncrementalScanCache.sessionFiles(under: omp.sessionsDir)
        let stamp = Self.binaryStamp(binaryPath)
        let plan = await ompCache.plan(files: files, binaryStamp: stamp)
        let listed = clock.now
        switch plan {
        case .full:
            await ompCache.applyFull(try await fullOmpScan(omp), files: files, binaryStamp: stamp)
            Self.log.info("omp full scan: \(files.count) files, listing \(listed - start, privacy: .public), total \(clock.now - start, privacy: .public)")
        case .partial(let changed, let removed):
            var rescanned: [Finding] = []
            for batchStart in stride(from: 0, to: changed.count, by: Self.pathBatchSize) {
                let batch = changed[batchStart..<min(batchStart + Self.pathBatchSize, changed.count)]
                let args = ["scan", "--emit", "findings"] + batch.flatMap { ["--path", $0] }
                rescanned += NDJSON.findings(in: try await run(args, environment: omp.environment).stdout)
            }
            await ompCache.applyPartial(omp.relabel(rescanned), changed: changed, removed: removed, files: files)
            Self.log.info("omp incremental scan: \(changed.count) changed, \(removed.count) removed of \(files.count), listing \(listed - start, privacy: .public), total \(clock.now - start, privacy: .public)")
        }
        return await ompCache.findings
    }

    static let log = Logger(subsystem: "ai.perplexity.numbat.bar", category: "scan")

    private func fullOmpScan(_ omp: OmpInstall) async throws -> [Finding] {
        let result = try await run(["scan", "--agent", "pi", "--emit", "findings"], environment: omp.environment)
        return omp.relabel(NDJSON.findings(in: result.stdout))
    }

    /// Identifies the numbat build: new rules invalidate cached findings. Hashing the content (not
    /// the mtime) keeps the cache across reproducible rebuilds of the same source.
    static func binaryStamp(_ path: String) -> String {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else { return path }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public func agents() async throws -> [AgentStatus] {
        var list = try AgentStatus.decodeList(try await run(["agents", "--format", "json"]).stdout)
        if let omp {
            let scoped = try AgentStatus.decodeList(try await run(["agents", "--format", "json"], environment: omp.environment).stdout)
            if let row = omp.agentRow(fromPiScopedAgents: scoped) { list.append(row) }
        }
        return list
    }

    public func timeline(artifactPath: String) async throws -> Timeline {
        let environment = omp.map { $0.owns(path: artifactPath) ? $0.environment : [:] } ?? [:]
        return try Timeline.decode(try await run(["timeline", "--path", artifactPath, "--format", "json"], environment: environment).stdout)
    }

    public func installHooks(_ agent: AgentStatus) async throws {
        guard let name = agent.cliName else { throw NumbatClientError.agentNotHookable(agent.agent) }
        let output = agent.environment.isEmpty ? LiveRecordFiles.standard(homeDirectory: homeDirectory) : LiveRecordFiles.omp(homeDirectory: homeDirectory)
        _ = try await run(
            ["hook", "install", "--agent", name, "--emit", "findings", "--output", "file", "--output-file", output],
            environment: agent.environment,
            executable: try hookBinary()
        )
    }

    public func uninstallHooks(_ agent: AgentStatus) async throws {
        guard let name = agent.cliName else { throw NumbatClientError.agentNotHookable(agent.agent) }
        _ = try await run(["hook", "uninstall", "--agent", name], environment: agent.environment, executable: try hookBinary())
    }

    public func version() async throws -> String {
        let out = String(decoding: try await run(["version"]).stdout, as: UTF8.self)
        return out.split(separator: "\n").first.map(String.init) ?? ""
    }
}
