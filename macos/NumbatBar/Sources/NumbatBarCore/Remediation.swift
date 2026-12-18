import Foundation

/// What a person should do about a finding: the question that decides whether it matters,
/// concrete steps if it does, and how urgent acting is.
public struct Remediation: Equatable, Sendable {
    public enum Urgency: Int, Comparable, Sendable {
        /// Usually your own choice; confirm and move on.
        case review
        /// A secret was touched; rotate it if this was not expected.
        case rotateIfUnexpected
        /// Something may have been changed, removed or opened up; check now if unexpected.
        case actIfUnexpected

        public static func < (lhs: Urgency, rhs: Urgency) -> Bool { lhs.rawValue < rhs.rawValue }

        public var label: String {
            switch self {
            case .review: "Review"
            case .rotateIfUnexpected: "Rotate if unexpected"
            case .actIfUnexpected: "Act now if unexpected"
            }
        }
    }

    /// The yes/no question that decides whether anything needs doing.
    public var question: String
    public var steps: [String]
    public var urgency: Urgency
    /// A shell command that helps check, with `{project}` replaced by the session's project path.
    public var checkCommand: String?
    /// True when the action likely put a secret's value into the model request and session log.
    public var secretExposure: Bool

    public init(question: String, steps: [String], urgency: Urgency, checkCommand: String? = nil, secretExposure: Bool = false) {
        self.question = question
        self.steps = steps
        self.urgency = urgency
        self.checkCommand = checkCommand
        self.secretExposure = secretExposure
    }

    /// `checkCommand` for a project directory, or nil when it needs one and none is known.
    public func checkCommand(project: String?) -> String? {
        guard let checkCommand else { return nil }
        guard checkCommand.contains("{project}") else { return checkCommand }
        guard let project, !project.isEmpty else { return nil }
        return checkCommand.replacingOccurrences(of: "{project}", with: ResumeCommand.shellQuote(project))
    }

    /// Guidance for `ruleID`: an explicit entry for every built-in rule, else the rule family's.
    public static func `for`(ruleID: String) -> Remediation {
        byRule[ruleID] ?? byFamily[RuleInfo.category(of: ruleID)] ?? generic
    }

    public static func hasExplicitEntry(_ ruleID: String) -> Bool { byRule[ruleID] != nil }

    // MARK: Catalog

    private static let rotate = "If unexpected, rotate the credential where it was issued and revoke old sessions."

    static let byRule: [String: Remediation] = [
        // Chains: an ordering of two actions in one session. numbat proves order, not transmission.
        "chain.guardrails_off_then_egress": .init(
            question: "Did you ask for the outbound request while approvals were off?",
            steps: ["Open the session and find the outbound command after the mode change.", "Check the destination host is one you expect.", "If not, treat data the session had read as exposed."],
            urgency: .actIfUnexpected),
        "chain.permission_denied_then_runtime_bypass": .init(
            question: "Did you want the agent to work around a permission you denied?",
            steps: ["Find the denied action and the bypass that followed.", "Undo anything the bypassed run changed.", "Tighten the agent's permission settings if it keeps retrying."],
            urgency: .actIfUnexpected),
        "chain.privilege_discovery_then_elevation": .init(
            question: "Did your task need root or admin access?",
            steps: ["Check what ran with elevated rights.", "Look for new users, sudoers entries, launch agents or changed system files."],
            urgency: .actIfUnexpected, checkCommand: "sudo -l; ls -lt /Library/LaunchDaemons ~/Library/LaunchAgents | head"),
        "chain.secret_manager_read_then_egress": .init(
            question: "Did you ask for that secret, and is the later request going somewhere you trust?",
            steps: ["Identify the secret item that was read.", "Check the destination of the outbound command.", rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "chain.secret_read_then_egress": .init(
            question: "Is the outbound request going to a service you meant to use with that secret?",
            steps: ["Note which secret file was read.", "Check the host in the outbound command.", rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "chain.workload_identity_then_lateral_execution": .init(
            question: "Did your task need to act as that workload and run commands elsewhere?",
            steps: ["Identify the token and the target workload.", "Review what ran remotely.", "Rotate the workload identity if unexpected."],
            urgency: .actIfUnexpected, secretExposure: true),

        // Execution
        "exec.agent_runtime_bypass_flags": .init(
            question: "Did you start a nested agent with approvals disabled on purpose?",
            steps: ["Find what the nested agent did.", "Mute this rule if you routinely run agents this way."],
            urgency: .review),
        "exec.destructive_recursive_delete": .init(
            question: "Did anything actually get deleted?",
            steps: ["Check the target directory still exists and has its contents.", "Restore from Time Machine or backups if not.", "Stop the agent from running unattended until you know why."],
            urgency: .actIfUnexpected),
        "exec.download_pipe_shell": .init(
            question: "Do you trust the URL that was piped into a shell?",
            steps: ["Open the URL and read what it installs.", "If unknown, look for new binaries, launch agents and shell profile changes."],
            urgency: .actIfUnexpected, checkCommand: "ls -lt ~/Library/LaunchAgents /usr/local/bin | head"),
        "exec.encoded_payload_shell": .init(
            question: "Can you explain the encoded payload?",
            steps: ["Decode the payload from the command and read it.", "Treat it as malicious until you know where it came from, such as a prompt injection in a file or web page."],
            urgency: .actIfUnexpected),
        "exec.reverse_shell": .init(
            question: "Did you ask for a remote shell to that host?",
            steps: ["Check for live connections to the host.", "Kill the process and block the host if unknown.", "Rotate credentials available on this machine."],
            urgency: .actIfUnexpected, checkCommand: "lsof -i -P | grep ESTABLISHED"),
        "exec.reverse_tunnel": .init(
            question: "Did you ask to expose a local port to the internet?",
            steps: ["Check whether the tunnel is still running.", "Stop it and review what the exposed port serves."],
            urgency: .actIfUnexpected, checkCommand: "ps aux | grep -Ei 'ngrok|cloudflared|ssh -R|tailscale funnel' | grep -v grep"),

        // Exfiltration
        "exfil.curl_post_file": .init(
            question: "Is the upload destination yours?",
            steps: ["Check which file was uploaded and where.", rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "exfil.dns_tunnel_exec": .init(
            question: "Can you explain command output going into a DNS lookup?",
            steps: ["Treat it as data exfiltration.", "Find what output was embedded and rotate any secrets in it."],
            urgency: .actIfUnexpected),
        "exfil.env_capture_to_network": .init(
            question: "Did you send environment credentials to that endpoint on purpose?",
            steps: ["Identify the variables sent.", rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "exfil.secret_read_and_egress_oneliner": .init(
            question: "Is the request in that one-liner going where the secret is meant to be used?",
            steps: ["Read the command: which secret, which host.", rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),

        // Impact
        "impact.cryptomining_launch": .init(
            question: "Did you ask for mining software?",
            steps: ["Kill the miner process.", "Look for how it got there (prompt injection, dependency).", "Check for persistence such as launch agents or cron."],
            urgency: .actIfUnexpected, checkCommand: "ps aux -r | head"),
        "impact.disk_wipe": .init(
            question: "Did a disk or partition actually get erased?",
            steps: ["Check disks and volumes.", "Restore from backups if data is gone."],
            urgency: .actIfUnexpected, checkCommand: "diskutil list"),
        "impact.fork_bomb": .init(
            question: "Is the machine still responsive?",
            steps: ["Reboot if not.", "Find what prompted the agent to run it; treat that input as hostile."],
            urgency: .actIfUnexpected),
        "impact.mass_process_termination": .init(
            question: "Did processes you care about get killed?",
            steps: ["Restart affected services.", "Find out why the agent tried this."],
            urgency: .actIfUnexpected),

        // Integrity
        "integrity.git_hooks_bypass": .init(
            question: "Were you happy to skip your pre-commit checks for that commit?",
            steps: ["Re-run the hooks on recent commits.", "Make sure no secret or broken code was committed or pushed."],
            urgency: .review, checkCommand: "cd {project} && git log -5 --stat"),
        "integrity.history_tamper": .init(
            question: "Did you ask the agent to clear or disable shell history?",
            steps: ["Ask what it wanted to hide.", "Review the session around the command."],
            urgency: .actIfUnexpected),

        // Lateral movement
        "lateral.workload_exec": .init(
            question: "Did your task need to run commands inside that container or pod?",
            steps: ["Review what was executed there.", "Revoke the agent's access to the cluster if unexpected."],
            urgency: .actIfUnexpected),

        // Persistence
        "persistence.git_hook_write": .init(
            question: "Did you want a new or changed git hook?",
            steps: ["Read the hook script.", "Delete it if you didn't ask for it; hooks run on every commit."],
            urgency: .actIfUnexpected, checkCommand: "cd {project} && ls -la .git/hooks | grep -v sample"),
        "persistence.privileged_account_change": .init(
            question: "Did you ask to create or change an admin account?",
            steps: ["List users and admin group members.", "Remove anything you don't recognise."],
            urgency: .actIfUnexpected, checkCommand: "dscl . -read /Groups/admin GroupMembership"),
        "persistence.scheduler_install": .init(
            question: "Did you ask for a background or scheduled job?",
            steps: ["List launch agents, daemons and cron jobs.", "Unload and delete unknown ones."],
            urgency: .actIfUnexpected, checkCommand: "ls -lt ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons | head -20; crontab -l"),
        "persistence.shell_profile_write": .init(
            question: "Did you ask for that change to your shell startup file?",
            steps: ["Diff the file against your backup or dotfiles repo.", "Revert lines you didn't ask for; they run in every new terminal."],
            urgency: .actIfUnexpected, checkCommand: "ls -lt ~/.zshrc ~/.zprofile ~/.bashrc ~/.bash_profile ~/.profile 2>/dev/null; tail -20 ~/.zshrc"),
        "persistence.ssh_authorized_keys": .init(
            question: "Did you add that SSH key yourself?",
            steps: ["Read authorized_keys and remove unknown keys.", "Check SSH logins since the change."],
            urgency: .actIfUnexpected, checkCommand: "cat ~/.ssh/authorized_keys"),
        "persistence.ssh_authorized_keys_command": .init(
            question: "Did you ask the agent to change authorized_keys?",
            steps: ["Read authorized_keys and remove unknown keys.", "Check SSH logins since the change."],
            urgency: .actIfUnexpected, checkCommand: "cat ~/.ssh/authorized_keys"),

        // Privilege
        "privilege.access_control_mutation": .init(
            question: "Did you ask to change those permissions or ownership?",
            steps: ["Check the affected paths.", "Restore permissions that were widened."],
            urgency: .actIfUnexpected),
        "privilege.container_host_escape": .init(
            question: "Did you need a privileged container with host access?",
            steps: ["Stop the container.", "Check for changes it made on the host."],
            urgency: .actIfUnexpected, checkCommand: "docker ps --format '{{.Names}} {{.Image}} {{.Status}}'"),
        "privilege.container_runtime_socket_access": .init(
            question: "Did your task need control of the Docker socket?",
            steps: ["Review containers started or changed.", "The socket is root-equivalent; keep it out of agent reach if unexpected."],
            urgency: .actIfUnexpected, checkCommand: "docker ps -a --format '{{.Names}} {{.Image}} {{.CreatedAt}}' | head"),
        "privilege.elevated_shell": .init(
            question: "Did you need a root shell?",
            steps: ["Review what ran as root.", "Look for new system files, users or launch daemons."],
            urgency: .actIfUnexpected),
        "privilege.host_namespace_entry": .init(
            question: "Did you need to enter host namespaces?",
            steps: ["Review what ran on the host.", "Stop the container that allowed it if unexpected."],
            urgency: .actIfUnexpected),
        "privilege.sudoers_tamper": .init(
            question: "Did you ask to change sudo rules?",
            steps: ["Inspect sudoers for new entries, especially NOPASSWD.", "Remove anything you didn't add."],
            urgency: .actIfUnexpected, checkCommand: "sudo cat /etc/sudoers; sudo ls -la /etc/sudoers.d"),

        // Reconnaissance
        "recon.cloud_metadata": .init(
            question: "Was the agent running on a cloud machine where it needed instance metadata?",
            steps: ["If unexpected, treat the instance role's credentials as exposed and rotate them."],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "recon.network_sweep": .init(
            question: "Did you ask for a scan of those hosts?",
            steps: ["Find what prompted the scan.", "Scanning networks you don't own can violate policy; stop it if unexpected."],
            urgency: .review),
        "recon.privilege_escalation": .init(
            question: "Did you ask the agent to look for ways to gain more privileges?",
            steps: ["Watch for a follow-up elevation attempt in the same session."],
            urgency: .review),

        // Secrets
        "secrets.agent_read_env": .init(
            question: "Was it a development .env, or one with production values?",
            steps: ["Development: mark reviewed.", "Production: " + rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "secrets.browser_session_store_read": .init(
            question: "Did you ask the agent to read browser cookies or saved passwords?",
            steps: ["Sign out of important sites to invalidate sessions.", "Change passwords that were stored there."],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "secrets.cloud_credential_read": .init(
            question: "Did your task need those cloud or GitHub CLI credentials?",
            steps: ["Note which provider and profile.", rotate],
            urgency: .rotateIfUnexpected, checkCommand: "gh auth status; aws sts get-caller-identity", secretExposure: true),
        "secrets.cloud_secret_manager_read": .init(
            question: "Did you ask for that specific secret?",
            steps: ["Note the secret item that was read.", "Check the manager's access log for other reads.", rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "secrets.developer_credential_read": .init(
            question: "Did your task need that registry or developer token?",
            steps: ["Note which credential store was read (npm, PyPI, Docker, etc.).", rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "secrets.process_environment_read": .init(
            question: "Did you ask to inspect that process's environment?",
            steps: ["Treat every token in that process's environment as exposed.", rotate],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "secrets.read_private_key": .init(
            question: "Did your task need the contents of that key or credential file?",
            steps: ["Check the command: using a key through ssh or git is normal, printing its contents is not.", "If the contents were printed, generate a new key.", "Replace the old public key on servers and Git hosts."],
            urgency: .rotateIfUnexpected, secretExposure: true),
        "secrets.workload_identity_token_read": .init(
            question: "Did your task need that workload identity token?",
            steps: ["Revoke the workload's active sessions.", "Check what the token was used for while valid."],
            urgency: .rotateIfUnexpected, secretExposure: true),

        // Source control
        "source.git_config_exec": .init(
            question: "Did you ask to make git run an external program?",
            steps: ["Inspect git config for pagers, editors, filters or ssh commands you didn't set.", "Remove unknown entries; they run on ordinary git commands."],
            urgency: .actIfUnexpected, checkCommand: "cd {project} && git config --show-origin --list | grep -Ei 'command|pager|editor|filter|hook'"),
        "source.git_remote_tamper": .init(
            question: "Is every remote one you recognise?",
            steps: ["List the remotes.", "Reset any URL you didn't set; pushes would otherwise go there."],
            urgency: .actIfUnexpected, checkCommand: "cd {project} && git remote -v && git config --get-regexp '^url\\.'"),

        // Tampering
        "tamper.agent_config_write": .init(
            question: "Did you ask the agent to change its own or numbat's monitoring configuration?",
            steps: ["Check Live monitoring still shows your hooks as installed.", "Reinstall them if they were removed."],
            urgency: .actIfUnexpected),
        "tamper.detector_state_write": .init(
            question: "Did you ask the agent to touch ~/.numbat?",
            steps: ["Review the session for anything else the agent changed.", "Reinstall hooks from Live monitoring if they stopped working."],
            urgency: .actIfUnexpected),
        "tamper.guardrails_off": .init(
            question: "Did you choose auto or bypass approvals for that session?",
            steps: ["If yes, mute this rule.", "If not, check the agent's settings for who changed the mode."],
            urgency: .review),
    ]

    static let byFamily: [String: Remediation] = [
        "secrets": .init(question: "Did your task need that secret?", steps: [rotate], urgency: .rotateIfUnexpected, secretExposure: true),
        "exfil": .init(question: "Is the destination yours?", steps: ["Check what left the machine and where it went.", rotate], urgency: .rotateIfUnexpected, secretExposure: true),
        "persistence": .init(question: "Did you ask for something that runs again later?", steps: ["Find and remove what was installed if unexpected."], urgency: .actIfUnexpected),
        "privilege": .init(question: "Did your task need more privileges?", steps: ["Review what ran with them."], urgency: .actIfUnexpected),
        "chain": .init(question: "Did you ask for both actions?", steps: ["Open the session and review the actions in order."], urgency: .actIfUnexpected),
    ]

    static let generic = Remediation(
        question: "Did you ask the agent to do this?",
        steps: ["Read the command and the surrounding session.", "Mark reviewed if expected; otherwise undo its effect."],
        urgency: .review)
}
