import Foundation

raiseFileLimit()
/// A panic's message is kept for the app, which shows why the vault stopped.
let supportFolder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/mitm-myself")
try? FileManager.default.createDirectory(at: supportFolder, withIntermediateDirectories: true)
supportFolder.appendingPathComponent("vault-exit.txt").path.withCString { vault_record_panics($0) }
let listener = NSXPCListener.service()
private let delegate = Listener()
listener.delegate = delegate
listener.resume()
