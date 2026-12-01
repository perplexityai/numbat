import Foundation

/// The running app's version, as stamped into Info.plist by scripts/bundle.sh.
enum AppVersion {
    /// "0.1.0 (82, f7acc0c)"; "development build" when run outside a bundle (swift run).
    static var display: String {
        let info = Bundle.main.infoDictionary ?? [:]
        guard let short = info["CFBundleShortVersionString"] as? String else { return "development build" }
        let details = [info["CFBundleVersion"] as? String, info["NumbatBarCommit"] as? String].compactMap { $0 }
        return details.isEmpty ? short : "\(short) (\(details.joined(separator: ", ")))"
    }
}
