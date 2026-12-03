import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct RemediationTests {
    /// New upstream rules must come with guidance rather than silently using a family fallback.
    @Test func everyBuiltInRuleHasExplicitGuidance() throws {
        let url = try #require(Bundle.module.url(forResource: "rule-catalog", withExtension: "json"))
        let rules = try JSONDecoder().decode([RuleInfo].self, from: Data(contentsOf: url))
        #expect(rules.count > 40)
        let missing = rules.map(\.id).filter { !Remediation.hasExplicitEntry($0) }
        #expect(missing.isEmpty, "add Remediation entries for: \(missing)")
        for rule in rules {
            let guidance = Remediation.for(ruleID: rule.id)
            #expect(!guidance.question.isEmpty && !guidance.steps.isEmpty, "\(rule.id)")
        }
    }

    @Test func unknownRulesFallBackByFamilyThenGeneric() {
        #expect(Remediation.for(ruleID: "secrets.custom_operator_rule").urgency == .rotateIfUnexpected)
        #expect(Remediation.for(ruleID: "secrets.custom_operator_rule").secretExposure)
        #expect(Remediation.for(ruleID: "brandnew.thing") == Remediation.generic)
    }

    @Test func checkCommandSubstitutesQuotedProject() {
        let git = Remediation.for(ruleID: "source.git_remote_tamper")
        #expect(git.checkCommand(project: "/p/it's") == #"cd '/p/it'\''s' && git remote -v && git config --get-regexp '^url\.'"#)
        #expect(git.checkCommand(project: nil) == nil)
        #expect(Remediation.for(ruleID: "persistence.ssh_authorized_keys").checkCommand(project: nil) == "cat ~/.ssh/authorized_keys")
    }

    @Test func secretRulesAreMarkedAsExposure() {
        for id in ["secrets.read_private_key", "secrets.agent_read_env", "chain.secret_read_then_egress", "exfil.curl_post_file"] {
            #expect(Remediation.for(ruleID: id).secretExposure, "\(id)")
        }
        #expect(!Remediation.for(ruleID: "integrity.git_hooks_bypass").secretExposure)
    }

    /// The check commands are meant to be pasted; each must at least parse as shell.
    @Test func checkCommandsAreValidShell() throws {
        for id in Remediation.byRule.keys.sorted() {
            guard let command = Remediation.for(ruleID: id).checkCommand(project: "/tmp/project") else { continue }
            let sh = Process()
            sh.executableURL = URL(fileURLWithPath: "/bin/zsh")
            sh.arguments = ["-n", "-c", command]
            try sh.run()
            sh.waitUntilExit()
            #expect(sh.terminationStatus == 0, "\(id): \(command)")
        }
    }
}
