import Foundation

/// Shell command that reopens an omp session, for jumping from a finding back into the conversation.
public enum ResumeCommand {
    /// `cd <project> && omp --resume <session file>`, or nil when the finding is not an omp session.
    public static func omp(for finding: Finding, projectPath: String?) -> String? {
        guard finding.sourceAgent == OmpInstall.sourceAgent,
              let session = finding.evidence.first?.localPath, session.hasSuffix(".jsonl") else { return nil }
        let resume = "omp --resume \(shellQuote(session))"
        guard let projectPath, !projectPath.isEmpty else { return resume }
        return "cd \(shellQuote(projectPath)) && \(resume)"
    }

    /// Single-quotes `value` for POSIX shells.
    public static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: #"'\''"#) + "'"
    }

    /// Writes an executable `.command` script that Terminal runs when opened, avoiding the
    /// Automation permission that scripting Terminal directly would need.
    public static func writeCommandFile(_ command: String, directory: URL = FileManager.default.temporaryDirectory) throws -> URL {
        let url = directory.appendingPathComponent("numbat-resume-\(UUID().uuidString).command")
        // The login shell gives the user's PATH, where omp lives.
        let script = "#!/bin/zsh -l\n\(command)\n"
        try Data(script.utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        return url
    }
}
