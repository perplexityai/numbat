import Foundation
import Testing
@testable import NumbatBarCore

@Suite struct StableCLITests {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("stable-\(UUID().uuidString)")

    func source(_ content: String) throws -> String {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let path = dir.appendingPathComponent("src-\(UUID().uuidString)").path
        try Data(content.utf8).write(to: URL(fileURLWithPath: path))
        return path
    }

    @Test func copiesExecutableIntoNewDirectory() throws {
        let dest = dir.appendingPathComponent("home/.numbat/bin/numbat").path
        #expect(try StableCLI.sync(from: source("v1"), to: dest))
        #expect(FileManager.default.isExecutableFile(atPath: dest))
        #expect(try String(contentsOfFile: dest, encoding: .utf8) == "v1")
    }

    @Test func identicalContentIsLeftAlone() throws {
        let dest = dir.appendingPathComponent("numbat").path
        let src = try source("same")
        try StableCLI.sync(from: src, to: dest)
        #expect(try StableCLI.sync(from: src, to: dest) == false)
    }

    @Test func changedContentReplacesAndLeavesNoStagingFiles() throws {
        let dest = dir.appendingPathComponent("numbat").path
        try StableCLI.sync(from: source("v1"), to: dest)
        #expect(try StableCLI.sync(from: source("v2"), to: dest))
        #expect(try String(contentsOfFile: dest, encoding: .utf8) == "v2")
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.contains(".partial-") }
        #expect(leftovers.isEmpty)
    }

    @Test func defaultPathIsUnderNumbatHome() {
        #expect(StableCLI.path(homeDirectory: "/h") == "/h/.numbat/bin/numbat")
    }
}
