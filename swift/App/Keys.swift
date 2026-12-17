import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

struct Preferences {
  var dedicated = true, protect = true, remember = true, load = true
  var lifetime = 0
  var mode = Mode.automation
  var timeout = 15, keepAlive = 30
  var jump = "", custom = "", algorithm = "Ed25519"
  var confirmUse = false
  var agentOption: String {
    load
      ? (confirmUse ? "confirm \(max(1,lifetime))h" : (lifetime > 0 ? "\(lifetime)h" : "yes"))
      : "no"
  }
}
enum KeyChoice: String, CaseIterable {
  case generate = "Generate dedicated key (Recommended)"
  case existing = "Use existing key"
  case standard = "Use default SSH key"
}
struct KeyPlan {
  var prefs = Preferences()
  var choice = KeyChoice.generate
  var automatic = true
  var manual = ""
}
protocol Vault {
  func put(_ path: String, secret: String) throws
  func get(_ path: String) throws -> String
  func status(_ path: String) -> String
}
struct AppleVault: Vault {
  func query(_ path: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "com.clustev.SSHKeyManager.recovery",
      kSecAttrAccount as String: path,
    ]
  }
  func put(_ path: String, secret: String) throws {
    var q = query(path)
    q[kSecAttrLabel as String] = "SSH Key Manager • " + (path as NSString).lastPathComponent
    q[kSecValueData as String] = Data(secret.utf8)
    q[kSecAttrSynchronizable as String] = false
    let rc = SecItemAdd(q as CFDictionary, nil)
    try require(
      rc == errSecSuccess,
      "Cannot create a unique Keychain entry (\(rc)). No key was generated. Unlock Keychain or turn off Remember in Advanced and enter a passphrase."
    )
  }
  func get(_ path: String) throws -> String {
    var q = query(path)
    q[kSecReturnData as String] = true
    var value: CFTypeRef?
    let rc = SecItemCopyMatching(q as CFDictionary, &value)
    guard rc == errSecSuccess, let d = value as? Data, let s = String(data: d, encoding: .utf8),
      !s.isEmpty
    else { throw Failure("Keychain recovery entry unavailable.") }
    return s
  }
  func status(_ path: String) -> String {
    var q = query(path)
    q[kSecReturnAttributes as String] = true
    let context = LAContext()
    context.interactionNotAllowed = true
    q[kSecUseAuthenticationContext as String] = context
    var value: CFTypeRef?
    return SecItemCopyMatching(q as CFDictionary, &value) == errSecSuccess ? "Saved" : "Unknown"
  }
}
protocol Agent {
  func list() -> Set<String>?
  func add(_ path: String, _ prefs: Preferences, secret: String?) throws
}
struct SystemAgent: Agent {
  func list() -> Set<String>? {
    guard let r = try? run("ssh-add", ["-l", "-E", "sha256"], errors: true) else { return nil }
    if r.status == 1 && r.text.contains("no identities") { return [] }
    guard r.status == 0 else { return nil }
    return Set(
      r.text.split(whereSeparator: { $0.isWhitespace }).map(String.init).filter {
        $0.hasPrefix("SHA256:")
      })
  }
  func add(_ path: String, _ prefs: Preferences, secret: String?) throws {
    var args = [String]()
    if prefs.remember && secret != nil { args.append("--apple-use-keychain") }
    if prefs.confirmUse { args.append("-c") }
    if prefs.lifetime > 0 { args += ["-t", "\(prefs.lifetime*3600)"] }
    let r = try run("ssh-add", args + [path], secret: secret)
    try require(r.status == 0, "SSH Agent could not load the key. Check your login session.")
  }
}
func passphrase() throws -> String {
  var bytes = [UInt8](repeating: 0, count: 32)
  try require(
    SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess,
    "Secure randomness unavailable.")
  return Data(bytes).base64EncodedString()
}
struct KeyService {
  let vault: Vault
  let agent: Agent
  func generate(_ path: String, _ plan: KeyPlan) throws -> String {
    if plan.prefs.load && agent.list() == nil && plan.prefs.protect && plan.prefs.remember
      && plan.automatic
    {
      throw Failure(
        "System SSH Agent is unavailable. Unlock your login session, or turn off agent loading in Advanced and enter a manual passphrase."
      )
    }
    let dir = (path as NSString).deletingLastPathComponent
    try directory(dir)
    try require(
      try info(path) == nil && info(path + ".pub") == nil, "Key already exists. Please retry.")
    let pref = plan.prefs
    let remember = pref.protect && pref.remember
    var phrase = ""
    if pref.protect {
      phrase = (remember && plan.automatic) ? try passphrase() : plan.manual
      try require(
        !phrase.isEmpty && clean(phrase) && phrase.utf8.count <= 480,
        "Enter a passphrase of up to 480 bytes.")
      if remember {
        try vault.put(path, secret: phrase)
        try require(
          try vault.get(path) == phrase, "Keychain verification failed. Key generation stopped.")
      }
    }
    // Generate in a private directory. link(2) never replaces another file.
    let scratch = dir + "/.generate-" + UUID().uuidString
    try directory(scratch)
    defer { try? fm.removeItem(atPath: scratch) }
    let file = scratch + "/identity"
    let type = pref.algorithm == "RSA 4096" ? ["-t", "rsa", "-b", "4096"] : ["-t", "ed25519"]
    let r = try run(
      "ssh-keygen", ["-q"] + type + ["-C", "ssh-key-manager", "-f", file], secret: phrase)
    try require(r.status == 0, "OpenSSH could not generate a key.")
    let fp = try fingerprint(file)
    try require(
      try fingerprint(file + ".pub") == fp
        && protection(file) == (pref.protect ? "Encrypted" : "Unencrypted"),
      "Key verification failed.")
    let test = try run(
      "ssh-keygen", ["-y", "-f", file], secret: remember ? try vault.get(path) : phrase)
    try require(test.status == 0, "Cannot unlock the generated key.")
    try require(link(file, path) == 0, "Key path already occupied.")
    try require(
      link(file + ".pub", path + ".pub") == 0, "Public key path occupied. Private key preserved.")
    if pref.load && agent.list() != nil {
      try agent.add(path, pref, secret: phrase.isEmpty ? nil : phrase)
      try require(agent.list()?.contains(fp) == true, "Agent did not confirm the new identity.")
    }
    return fp
  }
  func prepare(_ path: String, _ prefs: Preferences) throws {
    guard prefs.load, agent.list() != nil else { return }
    let fp = try fingerprint(path)
    if agent.list()?.contains(fp) == true { return }
    if prefs.remember && vault.status(path) == "Saved" {
      try agent.add(path, prefs, secret: vault.get(path))
    }
  }
}
func protection(_ path: String) -> String {
  guard let text = try? readText(path), text.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----"),
    let data = Data(base64Encoded: text.split(separator: "\n").dropFirst().dropLast().joined()),
    data.count > 20, data.starts(with: Data("openssh-key-v1\0".utf8))
  else { return "Unknown" }
  let length = data[15..<19].reduce(0) { $0 * 256 + Int($1) }
  guard length > 0, length < 100, data.count > 19 + length,
    let cipher = String(data: data[19..<(19 + length)], encoding: .ascii)
  else { return "Unknown" }
  return cipher == "none" ? "Unencrypted" : "Encrypted"
}
struct Identity {
  var fingerprintText = "Unknown", type = "Unknown", protectionText = "Unknown",
    keychain = "Unknown", agent = "Unknown", permissions = "Unknown"
  var related = [String]()
  var usage: String {
    related.isEmpty ? "Unknown" : related.count == 1 ? "Dedicated" : "Shared (\(related.count))"
  }
}
func inspect(_ profiles: [Profile], _ keys: KeyService) -> [String: Identity] {
  let loaded = keys.agent.list()
  var byPath = [String: Identity]()
  for p in profiles where byPath[p.key] == nil {
    var x = Identity()
    if let st = try? info(p.key) {
      x.permissions =
        st.st_mode & S_IFMT == S_IFREG && st.st_uid == getuid() && st.st_mode & 0o077 == 0
        ? "Private" : "Review permissions"
      if let fp = try? fingerprint(p.key) {
        x.fingerprintText = fp
        if let last = try? output("ssh-keygen", ["-lf", p.key]).split(separator: " ").last {
          let name = last.trimmingCharacters(in: CharacterSet(charactersIn: "()"))
          x.type = name == "ED25519" ? "Ed25519" : name
        }
        x.protectionText = protection(p.key)
        x.keychain = keys.vault.status(p.key)
        if let loaded { x.agent = loaded.contains(fp) ? "Loaded" : "Not loaded" }
      }
    } else {
      x.permissions = "Missing or inaccessible"
    }
    byPath[p.key] = x
  }
  var result = [String: Identity]()
  for p in profiles {
    var x = byPath[p.key]!
    if x.fingerprintText != "Unknown" {
      x.related = profiles.filter { byPath[$0.key]?.fingerprintText == x.fingerprintText }.map {
        $0.id
      }
    }
    result[p.id] = x
  }
  return result
}
