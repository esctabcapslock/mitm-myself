import Foundation

func testVault(in directory: URL) throws {
    let password = Data("synthetic test passphrase".utf8)
    guard let first = PassphraseVault.open(password: password, setup: true, directory: directory) else {
        fatalError("Could not initialize a passphrase vault")
    }
    let rules = Array(#"{"rules":"synthetic"}"#.utf8)
    let saved = vault_command(first, "saveRules", rules, rules.count)
    precondition(saved != nil)
    vault_release(saved)
    vault_free(first)

    precondition(PassphraseVault.open(password: Data("incorrect".utf8), setup: false, directory: directory) == nil)
    precondition(PassphraseVault.open(password: password, setup: true, directory: directory) == nil)
    guard let reopened = PassphraseVault.open(password: password, setup: false, directory: directory) else {
        fatalError("Could not reopen the vault")
    }
    guard let result = vault_command(reopened, "rules", [123, 125], 2) else {
        fatalError("Could not read the saved value")
    }
    precondition(String(cString: result) == #""synthetic""#)
    vault_release(result)
    vault_free(reopened)

    let envelope = directory.appendingPathComponent("vault.key")
    let mode = try FileManager.default.attributesOfItem(atPath: envelope.path)[.posixPermissions] as? Int
    precondition(mode == 0o600)
    var contents = try Data(contentsOf: envelope)
    contents[contents.count - 1] ^= 1
    try contents.write(to: envelope)
    precondition(PassphraseVault.open(password: password, setup: false, directory: directory) == nil)

    precondition(PassphraseVault.reset(directory: directory))
    precondition(PassphraseVault.reset(directory: directory))
    precondition(PassphraseVault.open(password: password, setup: false, directory: directory) == nil)
    let replacement = Data("replacement test passphrase".utf8)
    guard let fresh = PassphraseVault.open(password: replacement, setup: true, directory: directory) else {
        fatalError("Could not create a fresh vault after reset")
    }
    vault_free(fresh)
}

func testTouchID(in directory: URL) {
    let password = Data("synthetic test passphrase".utf8)
    guard let first = PassphraseVault.open(password: password, setup: true, directory: directory, onOpen: { key in
        precondition(VaultTouchID.enroll(databaseKey: key, in: directory), "Touch ID enrollment failed")
    }) else {
        fatalError("Could not initialize the Touch ID test vault")
    }
    let rules = Array(#"{"rules":"synthetic"}"#.utf8)
    let saved = vault_command(first, "saveRules", rules, rules.count)
    precondition(saved != nil)
    vault_release(saved)
    vault_free(first)

    precondition(VaultTouchID.isEnabled(in: directory))
    guard let reopened = PassphraseVault.openWithTouchID(directory: directory),
          let result = vault_command(reopened, "rules", [123, 125], 2)
    else { fatalError("Could not reopen the test vault with Touch ID") }
    precondition(String(cString: result) == #""synthetic""#)
    vault_release(result)
    vault_free(reopened)

    precondition(VaultTouchID.disable(in: directory))
    precondition(!VaultTouchID.isEnabled(in: directory))
    precondition(PassphraseVault.openWithTouchID(directory: directory) == nil)
    guard let fallback = PassphraseVault.open(password: password, setup: false, directory: directory) else {
        fatalError("Vault password did not work after disabling Touch ID")
    }
    vault_free(fallback)
}

let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
do {
    defer { try? FileManager.default.removeItem(at: directory) }
    if CommandLine.arguments.dropFirst().first == "--touch-id" {
        testTouchID(in: directory)
        print("Touch ID enrollment, unlock, removal, and password fallback passed")
    } else {
        try testVault(in: directory)
        print("Passphrase vault checks passed")
    }
}
