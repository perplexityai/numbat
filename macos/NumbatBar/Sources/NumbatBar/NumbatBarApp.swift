import SwiftUI

@main
struct NumbatBarApp: App {
    var body: some Scene {
        MenuBarExtra("Numbat", systemImage: "shield") {
            Text("Numbat")
                .padding()
        }
        .menuBarExtraStyle(.window)
    }
}
