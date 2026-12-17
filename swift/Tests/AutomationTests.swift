import Foundation

final class FakeProbe: ProbeClient {
  var status = "ok", fallback = true, allowSudo = true
  var fp: String = ""
  var calls = 0
  func config(_ p: Profile) throws -> [String] {
    ["identitiesonly yes", "usekeychain yes", "forwardagent no", "stricthostkeychecking true"]
  }
  func probe(_ p: Profile, _ kind: Probe) throws -> Reply {
    calls += 1
    if status != "ok" { return Reply(code: 255, text: "", log: status) }
    if kind == .withoutAgent && !fallback {
      return Reply(code: 255, text: "", log: "permission denied")
    }
    let text = kind == .privilege ? (allowSudo ? "SKM_SUDO" : "SKM_LIMITED") : "SSH_OK"
    return Reply(code: 0, text: text, log: "Server accepts key: ED25519 " + fp)
  }
}
struct MissingAgent: Agent {
  func list() -> Set<String>? { nil }
  func add(_ path: String, _ prefs: Preferences, secret: String?) throws {
    throw Failure("No agent")
  }
}
func automationTests(_ store: Store, _ keys: KeyService, _ ssh: MockSSH) throws {
  let d = Profile(host: "new.example.invalid", port: "22", user: "alice", key: "", alias: "new-web")
  let service = MigrationService(store: store, keys: keys, ssh: ssh)
  ssh.kind = .linux
  let change = try service.deploy(d, old: nil, options: Deployment()) { _ in }
  let p = change.profile
  try require(
    p.key.hasSuffix("/keys/skm-new-web") && p.codex.contains("ssh new-web")
      && !p.codex.contains(p.key), "Codex text or naming")
  var direct = p
  direct.alias = ""
  let state = try store.current()
  let cfg = state["cfg"]!
  for line in [
    "StrictHostKeyChecking yes", "ServerAliveInterval 30", "ServerAliveCountMax 6",
    "ConnectTimeout 15", "ForwardAgent no", "UseKeychain yes", "AddKeysToAgent yes",
    "IdentitiesOnly yes",
  ] {
    try require(cfg.contains(line), "Missing " + line)
  }
  try require(!cfg.contains("BatchMode"), "Global BatchMode")
  let effective = try output("ssh", ["-G", "-F", store.sd + "/config", p.alias])
  try require(
    effective.contains("hostname " + p.host) && effective.contains("identityfile " + p.key),
    "Effective alias")
  let again = try dedicated(p, store, keys.vault)
  let extra = "    ProxyJump bastion\n    Compression yes\n    # retain me\n"
  var original = state
  original["cfg"] = cfg.replacingOccurrences(of: "Host new-web\n", with: "Host new-web\n" + extra)
  let optimized = try updating(original, old: p, new: p, preferences: Preferences())
  try require(
    optimized["cfg"]!.contains(extra)
      && optimized["cfg"]!.hasSuffix("Host *\n    ServerAliveInterval 30\n"),
    "ProxyJump or global Host settings changed")
  try require(again != p.key, "Key path collision")
  let probe = FakeProbe()
  probe.fp = change.newFP
  let readiness = Readiness(client: probe, keys: keys)
  try require(
    readiness.test(direct).status == .limited, "Direct SSH requires an alias for automation")
  for _ in 1...2 { try require(readiness.test(p).status == .ready, "Repeat batch login") }
  let restart = Readiness(
    client: probe, keys: KeyService(vault: MockVault(), agent: MissingAgent()))
  try expectFailure { _ = try restart.keys.generate(store.sd + "/keys/no-agent", KeyPlan()) }
  try require(
    try info(store.sd + "/keys/no-agent") == nil,
    "Missing system agent must not strand an automatic key")
  let after = restart.test(p)
  try require(after.status == .ready && after.agent == "Unavailable", "Agent-free mock login")
  try require(after.health(Date().addingTimeInterval(3601)) == .unknown, "Expired status")
  probe.fallback = false
  try require(readiness.test(p).status == .limited, "Locked Keychain fallback")
  probe.fallback = true
  probe.allowSudo = false
  try require(readiness.test(p).status == .limited, "Restricted sudo")
  probe.allowSudo = true
  probe.fp = "SHA256:other"
  try require(readiness.test(p).status != .ready, "Unverified identity")
  probe.status = "REMOTE HOST IDENTIFICATION HAS CHANGED"
  try require(readiness.test(p).status == .changed, "Changed host")
  probe.status = "Connection timed out"
  try require(readiness.test(p).status == .offline, "Offline")
  probe.status = "Permission denied"
  try require(readiness.test(p).status == .auth, "Failed authentication")
  if let agent = keys.agent as? MockAgent {
    agent.loaded.remove(change.newFP)
    try keys.prepare(p.key, Preferences())
    try require(agent.loaded.contains(change.newFP), "Expired identity reload")
  }
  var advanced = Preferences()
  advanced.select(.secure)
  try require(advanced.lifetime == 1 && advanced.confirmUse && !advanced.remember, "Secure mode")
  advanced.custom = "ProxyCommand echo test"
  try expectFailure { _ = try advanced.directives() }
  var updated = state
  updated["cfg"] = cfg + "\n# interrupted\n"
  try directory(store.pending)
  try store.snapshot(state, store.pending + "/before")
  try store.snapshot(updated, store.pending + "/after")
  try writeText(updated["cfg"], store.sd + "/config")
  try store.locked { try store.restorePending() }
  try require(try store.current() == state, "Interrupted operation")
  print("PASS  New profile, effective SSH config, collision and clipboard content")
  print("PASS  Mock repeat access, relaunch, unavailable agent, expiry, locked vault, limited sudo")
  print("PASS  Host change, offline, auth failure, wrong identity and interrupted transaction")
}
