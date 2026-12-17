import CryptoKit
import Foundation
import SwiftUI

enum Mode: String, CaseIterable {
  case automation = "Automation"
  case interactive = "Interactive"
  case secure = "High Security"
}
extension Preferences {
  mutating func select(_ value: Mode) {
    mode = value
    switch value {
    case .automation:
      protect = true
      remember = true
      load = true
      dedicated = true
      lifetime = 0
      timeout = 15
      keepAlive = 30
      confirmUse = false
    case .interactive:
      confirmUse = false
      keepAlive = 0
      lifetime = 0
    case .secure:
      protect = true
      remember = false
      load = true
      lifetime = 1
      confirmUse = true
    }
  }
  func directives() throws -> [String] {
    try require(
      (1...120).contains(timeout) && (0...600).contains(keepAlive),
      "Check timeout and keep-alive settings.")
    var lines = [
      "UseKeychain " + (remember ? "yes" : "no"), "AddKeysToAgent " + agentOption,
      "ConnectTimeout \(timeout)", "ServerAliveInterval \(keepAlive)", "ServerAliveCountMax 6",
      "ForwardAgent no", "StrictHostKeyChecking " + (mode == .interactive ? "ask" : "yes"),
    ]
    if !jump.isEmpty {
      try require(
        valid(jump, "[A-Za-z0-9_][A-Za-z0-9_.@:,\\[\\]-]*"), "Enter a valid jump host or SSH alias."
      )
      lines.append("ProxyJump " + jump)
    }
    for entry in custom.split(separator: "\n") {
      let parts = entry.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
      try require(
        parts.count == 2
          && ["compression", "tcpkeepalive", "addressfamily", "ipqos", "connectionattempts"]
            .contains(parts[0].lowercased())
          && valid(parts[1], "[A-Za-z0-9_.-]+"),
        "Custom options support Compression, TCPKeepAlive, AddressFamily, IPQoS and ConnectionAttempts. Use one option and value per line."
      )
      lines.append(parts.joined(separator: " "))
    }
    return lines.map { "    " + $0 }
  }
}
extension Profile: Identifiable {
  var suggestedAlias: String {
    if !alias.isEmpty { return alias }
    return "skm-"
      + (user + "-" + host + "-" + port).replacingOccurrences(of: "[^a-zA-Z0-9._-]", with: "-")
  }
  var codex: String {
    "Connect to the server using the configured SSH alias:\n\nssh \(alias)\n\nUse the existing system SSH configuration.\nVerify connectivity before starting the requested task."
  }
}
enum Health: String, Codable {
  case ready = "Ready"
  case limited = "Limited"
  case auth = "Authentication required"
  case changed = "Host key changed"
  case offline = "Offline"
  case unknown = "Not tested"
  var color: Color {
    switch self {
    case .ready: return .green
    case .changed: return .red
    case .limited, .auth: return .orange
    case .offline, .unknown: return .secondary
    }
  }
  var symbol: String {
    switch self {
    case .ready: return "checkmark.circle.fill"
    case .changed: return "exclamationmark.shield.fill"
    case .auth: return "lock.fill"
    case .limited: return "circle.lefthalf.filled"
    case .offline: return "wifi.slash"
    case .unknown: return "circle.dotted"
    }
  }
}
struct Report: Codable {
  var status: Health
  var summary: String
  var agent = "Unknown", keychain = "Unknown", sudo = "Not tested"
  var date = Date()
  var signature = ""
  func health(_ now: Date = Date()) -> Health {
    now.timeIntervalSince(date) > 3600 || now < date ? .unknown : status
  }
}
func signature(_ p: Profile, _ fp: String) -> String {
  SHA256.hash(data: Data((p.row + "\n" + fp).utf8)).map { String(format: "%02x", $0) }.joined()
}
func reason(_ log: String) -> Report {
  let s = log.lowercased()
  if s.contains("remote host identification has changed") || s.contains("offending ")
    || s.contains("host key for ") && s.contains("has changed")
  {
    return Report(
      status: .changed,
      summary:
        "Host identity changed. Verify the fingerprint through a trusted channel. No trust records were changed."
    )
  }
  if [
    "connection timed out", "connection refused", "no route", "network is unreachable",
    "could not resolve", "operation timed out", "connection closed", "connection reset",
  ].contains(where: s.contains) {
    return Report(
      status: .offline, summary: "Connection failed. Check DNS, network, VPN, jump host and port.")
  }
  if s.contains("host key verification failed") {
    return Report(
      status: .auth,
      summary:
        "Host identity is not verified. Confirm the fingerprint interactively before using automation."
    )
  }
  if s.contains("partial success") || s.contains("keyboard-interactive") {
    return Report(
      status: .auth,
      summary: "The server may require an additional factor or interactive authentication.")
  }
  return Report(
    status: .auth,
    summary:
      "Key authentication failed. Check the assigned key, agent, Keychain and account policy.")
}
enum Probe { case login, withoutAgent, privilege }
struct Reply {
  var code: Int32
  var text: String
  var log: String
}
protocol ProbeClient {
  func config(_ p: Profile) throws -> [String]
  func probe(_ p: Profile, _ kind: Probe) throws -> Reply
}
struct OpenSSHProbe: ProbeClient {
  func config(_ p: Profile) throws -> [String] {
    try p.validateAlias()
    let target = p.alias.isEmpty ? ["-i", p.key, "-p", p.port, "-l", p.user, p.host] : [p.alias]
    return try output("ssh", ["-G"] + target).components(separatedBy: "\n")
  }
  func probe(_ p: Profile, _ kind: Probe) throws -> Reply {
    let file = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
    try writeText("", file)
    defer { try? fm.removeItem(atPath: file) }
    var args = [
      "-n", "-T", "-vv", "-E", file, "-o", "BatchMode=yes", "-o", "ControlMaster=no", "-o",
      "ControlPath=none", "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "-o",
      "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes", "-o", "AddKeysToAgent=no", "-o",
      "PermitLocalCommand=no", "-o", "RemoteCommand=none", "-o", "ConnectTimeout=15", "-o",
      "FingerprintHash=sha256", "-o", "PreferredAuthentications=publickey",
    ]
    if kind == .withoutAgent { args += ["-o", "IdentityAgent=none"] }
    if p.alias.isEmpty {
      args += ["-i", p.key, "-p", p.port, "-l", p.user, "-o", "IdentitiesOnly=yes"]
    }
    let cmd =
      kind == .privilege
      ? "if [ \"$(id -u)\" = 0 ]; then echo SKM_ROOT; elif command -v sudo >/dev/null 2>&1 && sudo -n -k /usr/bin/true </dev/null 2>/dev/null; then echo SKM_SUDO; else echo SKM_LIMITED; fi"
      : "echo SSH_OK"
    let r = try run("ssh", args + [p.dest, cmd])
    return Reply(code: r.status, text: r.text, log: try readText(file) ?? "")
  }
}
struct Readiness {
  let client: ProbeClient
  let keys: KeyService
  func test(_ p: Profile) -> Report {
    var r = Report(status: .unknown, summary: "No test result.")
    let fp = try? fingerprint(p.key)
    r.signature = signature(p, fp ?? "Unknown")

    do {
      try p.validate()
      guard let fp else {
        r.status = .auth
        r.summary = "Private key unavailable or missing."
        return r
      }
      let loaded = keys.agent.list()
      r.agent =
        loaded.map { $0.contains(fp) ? "Loaded" : "Available · key not loaded" } ?? "Unavailable"
      let cfg = try client.config(p)
      let identityOnly = cfg.contains("identitiesonly yes")
      let enabled = keys.vault.status(p.key) == "Saved"
      let secured = protection(p.key) == "Encrypted"
      if keys.vault.status(p.key) == "Saved" { r.keychain = "App recovery entry saved" }
      let login = try client.probe(p, .login)
      guard login.code == 0 else {
        let issue = reason(login.log)
        r.status = issue.status
        r.summary = issue.summary
        return r
      }
      guard login.text.components(separatedBy: "\n").contains("SSH_OK") && accepted(login.log, fp)
      else {
        r.status = .limited
        r.summary =
          "SSH returned successfully but the assigned key or test command could not be verified."
        return r
      }
      var issues = [String]()
      if p.alias.isEmpty {
        issues.append("Only direct login was verified. Add an alias to use Copy for Codex.")
      }
      if !cfg.contains("stricthostkeychecking true") && !cfg.contains("stricthostkeychecking yes") {
        issues.append("The saved profile does not enforce strict host checks.")
      }
      if !identityOnly { issues.append("IdentitiesOnly is not enabled.") }
      if !cfg.contains("forwardagent no") {
        issues.append("Agent forwarding is configured for this host.")
      }
      if secured {
        let backup = try? client.probe(p, .withoutAgent)
        if let backup, backup.code == 0,
          backup.text.components(separatedBy: "\n").contains("SSH_OK"), accepted(backup.log, fp)
        {
          r.keychain = "Login verified without agent"
        } else {
          r.keychain =
            enabled ? "Saved in app • agent-free login unverified" : "System integration unverified"
          issues.append("Access may depend on the current agent.")
        }
      } else {
        r.keychain = "Not required or unknown"
      }
      let sudo = try? client.probe(p, .privilege)
      if let sudo, sudo.code == 0, accepted(sudo.log, fp), sudo.text.hasSuffix("SKM_ROOT") {
        r.sudo = "Root account • sudo not required"
      } else if let sudo, sudo.code == 0, accepted(sudo.log, fp), sudo.text.hasSuffix("SKM_SUDO") {
        r.sudo = "Verified for /usr/bin/true only"
      } else {
        r.sudo = "Not verified or unsupported"
        issues.append("Noninteractive sudo was not confirmed.")
      }
      r.status = issues.isEmpty ? .ready : .limited
      r.summary = (["Fresh SSH login and SSH_OK verified."] + issues).joined(separator: " ")
    } catch {
      r.status = .limited
      r.summary = "Check the SSH alias and effective configuration. \(error)"
    }
    return r
  }
}
let liveProbe = Readiness(client: OpenSSHProbe(), keys: liveKeys)

struct AdvancedOptions: View {
  @Binding var prefs: Preferences
  var body: some View {
    Picker("Connection mode", selection: Binding(get: { prefs.mode }, set: { prefs.select($0) })) {
      ForEach(Mode.allCases, id: \.self) { mode in Text(mode.rawValue).tag(mode) }
    }
    Picker("Key algorithm", selection: $prefs.algorithm) {
      Text("Ed25519").tag("Ed25519")
      Text("RSA 4096").tag("RSA 4096")
    }
    Toggle("Load into SSH Agent", isOn: $prefs.load)
    if prefs.load {
      Picker("Agent lifetime", selection: $prefs.lifetime) {
        if prefs.mode != .secure { Text("Until logout").tag(0) }
        ForEach([1, 8, 24], id: \.self) { n in Text(n == 1 ? "1 hour" : "\(n) hours").tag(n) }
      }.help("Apple Keychain can unlock the key again after the timeout.")
      if prefs.mode == .secure { Toggle("Confirm agent use", isOn: $prefs.confirmUse) }
    }
    Stepper("Connection timeout · \(prefs.timeout)s", value: $prefs.timeout, in: 1...120)
    Stepper("Keep alive · \(prefs.keepAlive)s", value: $prefs.keepAlive, in: 0...600, step: 5)
    TextField("ProxyJump", text: $prefs.jump, prompt: Text("Optional jump host"))
    TextField("Custom SSH options", text: $prefs.custom, axis: .vertical).lineLimit(1...4).help(
      "One per line. Compression, TCPKeepAlive, AddressFamily, IPQoS or ConnectionAttempts.")
  }
}
struct Preview {
  let before: FileState
  let after: FileState
  let summary: String
  let targets: [Profile]
}
