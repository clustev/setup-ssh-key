import Foundation

final class MockVault: Vault {
  var items = [String: String]()
  var broken = false
  func put(_ path: String, secret: String) throws { items[path] = secret }
  func get(_ path: String) throws -> String { broken ? "bad" : items[path] ?? "" }
  func status(_ path: String) -> String { items[path] == nil ? "Unknown" : "Saved" }
}
final class MockAgent: Agent {
  var loaded = Set<String>()
  func list() -> Set<String>? { loaded }
  func add(_ path: String, _ prefs: Preferences, secret: String?) throws {
    let r = try run("ssh-keygen", ["-y", "-f", path], secret: secret ?? "")
    try require(r.status == 0, "Agent mock could not unlock identity.")
    loaded.insert(try fingerprint(path))
  }
}
final class MockSSH: Session, Transport {
  var kind = RemoteKind.unix
  var checks = 0, failAt = 0, installs = 0, removals = 0
  func open(_ profile: Profile, login: String?, password: Bool, prefs: Preferences) throws
    -> Session
  { self }
  func install(_ parts: [String], fingerprint: String, shared: Bool) throws { installs += 1 }
  func check(_ profile: Profile, jump: String) throws {
    checks += 1
    if checks == failAt { throw Failure("Simulated login failure") }
  }
  func remove(_ profile: Profile, old: String, keep: String) throws {
    try require(old != keep, "wrong target")
    removals += 1
  }
}
func expectFailure(_ action: () throws -> Void) throws {
  do { try action() } catch { return }
  throw Failure("Expected an error")
}
@main struct Tests {
  static func main() throws {
    umask(0o077)
    let root = fm.temporaryDirectory.appendingPathComponent("SKM-tests-" + UUID().uuidString).path
    try directory(root)
    defer { try? fm.removeItem(atPath: root) }
    let store = Store(sd: root + "/.ssh")
    try directory(store.sd)
    try directory(store.sd + "/keys")
    let agent = MockAgent()
    let vault = MockVault()
    let ssh = MockSSH()
    let keys = KeyService(vault: vault, agent: agent)
    let service = MigrationService(store: store, keys: keys, ssh: ssh)
    let old = store.sd + "/test"
    vault.broken = true
    try expectFailure { _ = try keys.generate(old, KeyPlan()) }
    try require(try info(old) == nil, "Key written before recovery was verified")
    vault.broken = false
    let fp = try keys.generate(old, KeyPlan())
    try require(
      protection(old) == "Encrypted" && agent.loaded.contains(fp), "Encryption or loading failed")
    try require(
      try run("ssh-keygen", ["-y", "-f", old], secret: "wrong-test-password").status != 0,
      "Invalid secret accepted")
    print("PASS  Recovery failure, encrypted Ed25519, unlock and wrong passphrase")
    var manual = KeyPlan()
    manual.automatic = false
    manual.manual = "temporary-test-only"
    manual.prefs.remember = false
    let custom = store.sd + "/manual"
    _ = try keys.generate(custom, manual)
    try require(vault.items[custom] == nil, "Manual secret persisted")
    manual.prefs.protect = false
    let plain = store.sd + "/plain"
    _ = try keys.generate(plain, manual)
    try require(protection(plain) == "Unencrypted", "Explicit unprotected key")
    try expectFailure { _ = try keys.generate(plain, manual) }
    let copy = store.sd + "/copy"
    try fm.copyItem(atPath: old, toPath: copy)
    let a = Profile(host: "192.0.2.1", port: "22", user: "alice", key: old, alias: "demo")
    var b = a
    b.host = "192.0.2.2"
    b.alias = "other"
    b.key = copy
    var c = a
    c.host = "192.0.2.3"
    c.alias = "third"
    c.key = plain
    var missing = c
    missing.host = "192.0.2.4"
    missing.key = root + "/missing"
    let audit = inspect([a, b, c, missing], keys)
    try require(
      audit[a.id]?.related.count == 2 && audit[c.id]?.usage == "Dedicated"
        && audit[missing.id]?.usage == "Unknown", "Audit mismatch")
    print("PASS  Shared fingerprints, missing key, manual and unencrypted keys, collision refusal")
    let initial = "Host *\n    ServerAliveInterval 30\n"
    try writeText(initial, store.sd + "/config")
    let start = try store.current()
    let s = try updating(updating(start, old: nil, new: a), old: nil, new: b)
    try store.commit(start, s)
    let change = try service.deploy(a, old: a, options: Deployment()) { _ in }
    try require(ssh.installs == 1 && ssh.checks == 2 && ssh.removals == 0, "Migration ordering")
    let saved = try store.current()
    try require(
      saved["cfg"]!.hasSuffix(initial) && saved["cfg"]!.contains("UseKeychain yes")
        && saved["cfg"]!.contains("AddKeysToAgent yes") && fm.fileExists(atPath: old),
      "Configuration isolation")
    try service.revoke(change)
    try require(ssh.removals == 1 && fm.fileExists(atPath: old), "Revocation")
    ssh.failAt = ssh.checks + 2
    try expectFailure { _ = try service.deploy(b, old: b, options: Deployment()) { _ in } }
    try require(try store.current() == saved && ssh.removals == 1, "Rollback failed")
    ssh.kind = .windows
    let win = try service.deploy(b, old: b, options: Deployment()) { _ in }
    try require(
      !win.removable && win.profile.key != change.profile.key, "Windows revocation or naming")
    try expectFailure { try service.revoke(win) }
    try require(
      accepted("Server accepts key: ED25519 " + fp, fp)
        && !accepted("Server accepts key: " + fp + "\nServer accepts key: SHA256:other", fp),
      "Wrong fingerprint accepted")
    try automationTests(store, keys, ssh)
    print("PASS  Unix migration, isolated config, explicit revocation, rollback and Windows policy")
  }
}
