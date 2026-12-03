import NumbatBarCore
import ServiceManagement
import SwiftUI

public struct SettingsView: View {
    let store: MonitorStore
    let notifier: UserNotifier
    let resolveBinary: () -> String?

    public init(store: MonitorStore, notifier: UserNotifier, resolveBinary: @escaping () -> String?) {
        self.store = store
        self.notifier = notifier
        self.resolveBinary = resolveBinary
    }

    @State private var binaryPath = ""
    @State private var interval = 15
    @State private var threshold: Severity? = .medium
    @State private var launchAtLogin = false
    @State private var detectedPath: String?
    @State private var version: String?
    @State private var notificationStatus: UserNotifier.Status?
    @State private var terminal: TerminalApp = .terminal

    public var body: some View {
        Form {
            Section {
                TextField("numbat binary", text: $binaryPath, prompt: Text("Auto-detect"))
                    .onSubmit(applyBinaryPath)
                HStack {
                    Text(statusText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    Spacer()
                    Button("Choose…", action: chooseBinary)
                }
            } header: {
                Text("numbat CLI")
            }

            Section("Scanning") {
                Picker("Scan every", selection: $interval) {
                    ForEach(Preferences.scanIntervalChoices, id: \.self) { minutes in
                        Text(minutes == 60 ? "hour" : "\(minutes) minutes").tag(minutes)
                    }
                }
                .onChange(of: interval) { _, value in
                    store.preferences.scanIntervalMinutes = value
                    store.startScheduling()
                }
                Picker("Notify for", selection: $threshold) {
                    Text("Critical only").tag(Severity?.some(.critical))
                    Text("High and above").tag(Severity?.some(.high))
                    Text("Medium and above").tag(Severity?.some(.medium))
                    Text("Everything").tag(Severity?.some(.low))
                    Text("Never").tag(Severity?.none)
                }
                .onChange(of: threshold) { _, value in
                    store.preferences.notifyThreshold = value
                    if value != nil { notifier.requestAuthorization() }
                }
                if threshold != nil, notificationStatus == .denied {
                    HStack(alignment: .firstTextBaseline) {
                        Label("macOS is blocking Numbat's notifications", systemImage: "bell.slash")
                            .font(.caption)
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Open System Settings") { notifier.openSystemSettings() }
                            .controlSize(.small)
                    }
                }
                Toggle("Open at login", isOn: $launchAtLogin)
                    .onChange(of: launchAtLogin) { _, enabled in setLaunchAtLogin(enabled) }
            }

            Section("omp") {
                Picker("Resume sessions in", selection: $terminal) {
                    ForEach(TerminalLauncher.installed, id: \.self) { app in
                        Text(app.displayName).tag(app)
                    }
                }
                .onChange(of: terminal) { _, value in store.preferences.resumeTerminal = value }
            }

            Section {
                LabeledContent("NumbatBar", value: AppVersion.display)
                    .textSelection(.enabled)
                LabeledContent("Location", value: abbreviateHome(Bundle.main.bundlePath))
                    .textSelection(.enabled)
            }
        }
        .formStyle(.grouped)
        .frame(width: 440)
        .fixedSize(horizontal: false, vertical: true)
        .onAppear(perform: load)
        .task { notificationStatus = await notifier.status() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { notificationStatus = await notifier.status() }
        }
    }

    private var statusText: String {
        guard let detectedPath else { return "Not found. Install with go install github.com/perplexityai/numbat/cmd/numbat@latest" }
        return [version, abbreviateHome(detectedPath)].compactMap { $0 }.joined(separator: " · ")
    }

    private func load() {
        let prefs = store.preferences
        binaryPath = prefs.binaryPath
        interval = prefs.scanIntervalMinutes
        threshold = prefs.notifyThreshold
        launchAtLogin = SMAppService.mainApp.status == .enabled
        terminal = TerminalLauncher.resolved(prefs)
        refreshDetection()
    }

    private func refreshDetection() {
        detectedPath = resolveBinary()
        version = nil
        let client = NumbatClient(binaryPath: detectedPath)
        Task { version = try? await client.version() }
    }

    private func applyBinaryPath() {
        store.preferences.binaryPath = binaryPath.trimmingCharacters(in: .whitespaces)
        refreshDetection()
        Task { await store.refresh() }
    }

    private func chooseBinary() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "Choose the numbat executable"
        if panel.runModal() == .OK, let url = panel.url {
            binaryPath = url.path
            applyBinaryPath()
        }
    }

    private func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            launchAtLogin = SMAppService.mainApp.status == .enabled
        }
    }
}
