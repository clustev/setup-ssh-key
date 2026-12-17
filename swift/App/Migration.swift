import Foundation

enum RemoteKind: String {
  case unix = "Unix"
  case windows = "Windows"
  case linux = "Linux"
}
protocol Session {
  var kind: RemoteKind { get }
  func install(_ parts: [String], fingerprint: String, shared: Bool) throws
}
func preflight(_ next: FileState, _ p: Profile, _ prefs: Preferences) throws {
  guard let cfg = next["cfg"] else { throw Failure("Missing SSH config.") }
  let file = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
  try writeText(cfg, file)
  defer { try? fm.removeItem(atPath: file) }
  let result = try output("ssh", ["-G", "-F", file, p.alias]).components(separatedBy: "\n")
  try require(
    result.contains("user " + p.user) && result.contains("port " + p.port)
      && result.contains("hostname " + p.host) && result.contains("identityfile " + p.key)
      && result.contains("identitiesonly yes") && result.contains("forwardagent no"),
    "Effective SSH settings conflict with this profile. Check Include and Host directives.")
  if prefs.mode != .interactive {
    try require(
      result.contains("stricthostkeychecking true") || result.contains("stricthostkeychecking yes"),
      "Strict host checking is not effective.")
  }
}
protocol Transport {
  func open(_ profile: Profile, login: String?, password: Bool, prefs: Preferences) throws
    -> Session
  func check(_ profile: Profile, jump: String) throws
  func remove(_ profile: Profile, old: String, keep: String) throws
}
final class OpenSession: Session {
  let dir = "/tmp/skm-" + UUID().uuidString
  let dest: String
  var control: [String]
  var kind = RemoteKind.unix
  init(_ p: Profile, login: String?, password: Bool, prefs: Preferences) throws {
    try p.validateAlias()
    dest = p.dest
    let sock = dir + "/s"
    control = ["-S", sock, "-p", p.port, "-l", p.user]
    try directory(dir)
    var args = connection(p, login, master: true)
    if !prefs.jump.isEmpty { args += ["-J", prefs.jump] }
    if password {
      args += [
        "-o", "PubkeyAuthentication=no", "-o",
        "PreferredAuthentications=keyboard-interactive,password",
      ]
    }
    let r = try run(
      "ssh",
      ["-M", "-S", sock, "-Nf", "-o", "ControlPersist=120", "-o", "StrictHostKeyChecking=ask"]
        + args + [dest], capture: false)
    try require(
      r.status == 0,
      "Cannot sign in to \(p.id). Check the server address, login method or host fingerprint.")
    let probe = try remote("/bin/sh", "uname -s\n")
    if probe.status == 0
      && ["Darwin", "Linux", "FreeBSD", "OpenBSD", "NetBSD"].contains(probe.text)
    {
      kind = probe.text == "Linux" ? .linux : .unix
    } else {
      let win = try windows("Write-Output 'WINDOWS'")
      try require(win.status == 0 && win.text == "WINDOWS", "Unsupported remote shell.")
      kind = .windows
    }
  }
  deinit {
    _ = try? run("ssh", control + ["-O", "exit", dest])
    try? fm.removeItem(atPath: dir)
  }
  func remote(_ cmd: String, _ data: String) throws -> ResultText {
    _ = try output("ssh", control + ["-O", "check", dest])
    return try run(
      "ssh",
      control + [
        "-T", "-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no", "-o",
        "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", dest, cmd,
      ], input: data, errors: true)
  }
  func windows(_ script: String) throws -> ResultText {
    try remote(windowsCommand(), Data(script.utf8).base64EncodedString() + "\n")
  }
  func install(_ parts: [String], fingerprint fp: String, shared: Bool) throws {
    let result: ResultText
    if kind != .windows {
      if kind == .linux {
        let check = try remote("/bin/sh", unixAudit(fp, "install"))
        try require(
          check.status == 0, "Linux preflight failed. Check account permissions and SSH settings.")
      }
      let body = installUnix.replacingOccurrences(of: "KTYPE", with: parts[0]).replacingOccurrences(
        of: "KDATA", with: parts[1])
      result = try remote("/bin/sh", body)
    } else {
      let role = try windows(
        #"$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {'ADMIN'} else {'USER'}"#
      )
      try require(
        role.status == 0 && ["ADMIN", "USER"].contains(role.text),
        "Unable to verify Windows account role.")
      if role.text == "ADMIN" && !shared {
        throw Failure(
          "Windows administrator detected. Enable the shared administrator file in Advanced only if appropriate."
        )
      }
      let mode = role.text == "ADMIN" ? "admin" : "user"
      result = try windows(
        "$mode = '\(mode)'\n$key = '\(parts.joined(separator:" ")) ssh-key-manager'\n"
          + installWindows)
    }
    try require(
      result.status == 0,
      "Server did not confirm the update. Check authorized_keys and permissions.")
  }
}
struct SSHTransport: Transport {
  func open(_ p: Profile, login: String?, password: Bool, prefs: Preferences) throws -> Session {
    try OpenSession(p, login: login, password: password, prefs: prefs)
  }
  func check(_ p: Profile, jump: String) throws { try verify(p, unlock: true, jump: jump) }
  func remove(_ profile: Profile, old: String, keep: String) throws {
    try require(
      valid(old, "[A-Za-z0-9+/=]+") && valid(keep, "[A-Za-z0-9+/=]+") && old != keep,
      "Invalid key pair.")
    let body = "old='\(old)'\nkeep='\(keep)'\n" + removeUnix
    let r = try run(
      "ssh",
      ["-T", "-o", "StrictHostKeyChecking=yes", "-o", "PreferredAuthentications=publickey"]
        + connection(profile, profile.key) + [profile.dest, "/bin/sh"], input: body, errors: true)
    try require(r.status == 0, "Removal unconfirmed. Verify the server manually.")
  }
}
func publicFields(_ file: String) throws -> [String] {
  let fp = try fingerprint(file)
  if let s = try readText(file + ".pub"), s.split(separator: "\n").count == 1,
    try fingerprint(file + ".pub") == fp
  {
    let parts = s.split(whereSeparator: { $0.isWhitespace }).prefix(2).map(String.init)
    if parts.count == 2 && valid(parts[0], "(?:ssh-|sk-|ecdsa-)[a-zA-Z0-9@._+-]+")
      && valid(parts[1], "[a-zA-Z0-9+/=]+")
    {
      return parts
    }
  }
  let parts = try output("ssh-keygen", ["-y", "-f", file]).split(separator: " ").prefix(2).map(
    String.init)
  try require(
    parts.count == 2 && valid(parts[0], "[a-zA-Z0-9@._+-]+") && valid(parts[1], "[a-zA-Z0-9+/=]+"),
    "Invalid public key.")
  return parts
}
struct Change: Identifiable {
  let id = UUID()
  let previous: Profile?
  let profile: Profile
  let kind: RemoteKind
  let oldFP: String?
  let newFP: String
  var removable: Bool { kind != .windows && oldFP != nil && previous != nil }
}
struct Deployment {
  var plan = KeyPlan()
  var password = false, shared = false
  var loginKey = ""
}
struct MigrationService {
  let store: Store
  let keys: KeyService
  let ssh: Transport
  func deploy(_ draft: Profile, old: Profile?, options: Deployment, progress: (String) -> Void)
    throws -> Change
  {
    var p = draft
    let state = try store.current()
    let profiles = try decodeProfiles(state)
    if let old {
      try require(profiles.contains(old) && old.id == p.id, "Profile changed. Reload and retry.")
    }
    let pref = options.plan.prefs
    let creating = options.plan.choice == .generate
    if p.alias.isEmpty {
      let hint = (p.user + "-" + p.host + "-" + p.port).replacingOccurrences(
        of: "[^a-zA-Z0-9._-]", with: "-")
      p.alias = "skm-" + hint
    }
    if creating { p.key = try dedicated(p, store, keys.vault) }
    if options.plan.choice == .standard { p.key = store.sd + "/id_ed25519" }
    try p.validate()
    let next = try updating(state, old: old, new: p, preferences: pref)
    try preflight(next, p, pref)
    let previousFP = old.flatMap { try? fingerprint($0.key) }
    progress("Checking access")
    var initial = old ?? p
    if old == nil { initial.alias = "" }
    var login = options.loginKey.isEmpty ? old?.key : options.loginKey
    if login == nil && !creating { login = p.key }
    if let file = login, !options.password, fm.fileExists(atPath: file) {
      try keys.prepare(file, pref)
    }
    let session = try ssh.open(
      initial, login: options.password ? nil : login, password: options.password, prefs: pref)
    try directory(store.sd)
    progress("Preparing identity")
    if creating {
      _ = try keys.generate(p.key, options.plan)
    } else {
      try keys.prepare(p.key, pref)
    }
    let fp = try fingerprint(p.key)
    try require(fp != previousFP, "This key is already assigned.")
    let fields = try publicFields(p.key)
    do {
      progress("Installing public key")
      try session.install(fields, fingerprint: fp, shared: options.shared)
      progress("Verifying independent login")
      var trial = p
      trial.alias = ""
      if let old, !old.alias.isEmpty { trial.host = old.alias }
      try ssh.check(trial, jump: pref.jump)
      progress("Saving and checking profile")
      try store.commit(state, next) { try ssh.check(p, jump: "") }
    } catch {
      store.log("Key setup", p.id, "Review remote changes")
      throw Failure(
        "\(error) The new public key may be present remotely. No previous key was revoked. Review local settings before retrying."
      )
    }
    store.log("Verified", p.id, fp)
    return Change(previous: old, profile: p, kind: session.kind, oldFP: previousFP, newFP: fp)
  }
  func revoke(_ change: Change) throws {
    guard change.removable, let previous = change.previous else {
      throw Failure("Manual removal required.")
    }
    let p = change.profile
    try require(
      try decodeProfiles(store.current()).contains(p) && fingerprint(p.key) == change.newFP
        && fingerprint(previous.key) == change.oldFP, "Profile or key changed. Removal stopped.")
    try ssh.check(p, jump: "")
    let old = try publicFields(previous.key)[1]
    let keep = try publicFields(p.key)[1]
    try ssh.remove(p, old: old, keep: keep)
    store.log("Revoked previous public key", p.id)
    do { try ssh.check(p, jump: "") } catch {
      throw Failure("Old key removed. New login unverified. Check the remote backup.")
    }
  }
}
