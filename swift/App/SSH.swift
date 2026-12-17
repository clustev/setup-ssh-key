import Darwin
import Foundation

struct ResultText {
  let status: Int32
  let text: String
}
@discardableResult
func run(
  _ tool: String, _ args: [String], input: String? = nil, capture: Bool = true,
  errors: Bool = false, secret: String? = nil
) throws -> ResultText {
  let p = Process()
  p.executableURL = URL(fileURLWithPath: "/usr/bin/" + tool)
  p.arguments = args
  var env = ProcessInfo.processInfo.environment
  env["LC_ALL"] = "C"
  env["SSH_ASKPASS_REQUIRE"] = "force"
  env["SSH_ASKPASS"] =
    Bundle.main.executableURL!.deletingLastPathComponent().appendingPathComponent("Prompt").path
  env["DISPLAY"] = "local"
  env["SKM_PIPE"] = nil
  if tool == "ssh-add" {
    env["APPLE_SSH_ADD_BEHAVIOR"] = args.contains("--apple-use-keychain") ? nil : "openssh"
  }
  if args.contains("BatchMode=yes") {
    env["SSH_ASKPASS_REQUIRE"] = "never"
    env["SSH_ASKPASS"] = nil
  }
  if !capture {
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
  }
  p.standardInput = FileHandle.nullDevice
  let out = Pipe()
  let source = Pipe()
  if capture {
    p.standardOutput = out
    p.standardError = errors ? out.fileHandleForWriting : FileHandle.nullDevice
  }
  if input != nil { p.standardInput = source }
  let pipe = Pipe()
  if let secret {
    try require(
      (tool == "ssh-keygen" || tool == "ssh-add") && clean(secret) && secret.utf8.count <= 480,
      "Invalid key input.")
    env["SKM_PIPE"] = "1"
    p.standardError = pipe.fileHandleForReading
    try pipe.fileHandleForWriting.write(contentsOf: Data((secret + "\n" + secret + "\n").utf8))
    pipe.fileHandleForWriting.closeFile()
  }
  p.environment = env
  try p.run()
  let timer = DispatchWorkItem { if p.isRunning { p.terminate() } }
  if args.contains("BatchMode=yes") {
    DispatchQueue.global().asyncAfter(deadline: .now() + 60, execute: timer)
  }
  defer { timer.cancel() }
  if let input {
    try? source.fileHandleForWriting.write(contentsOf: Data(input.utf8))
    source.fileHandleForWriting.closeFile()
  }
  let data = capture ? out.fileHandleForReading.readDataToEndOfFile() : Data()
  p.waitUntilExit()
  return ResultText(
    status: p.terminationStatus,
    text: String(decoding: data, as: UTF8.self).trimmingCharacters(in: .newlines))
}
func output(_ tool: String, _ args: [String]) throws -> String {
  let r = try run(tool, args)
  try require(r.status == 0, "\(tool) failed (exit \(r.status)).")
  return r.text
}
func fingerprint(_ file: String) throws -> String {
  guard let st = try info(file), st.st_mode & S_IFMT == S_IFREG else {
    throw Failure("Key missing or not a regular file: \(file)")
  }
  let fields = try output("ssh-keygen", ["-lf", file, "-E", "sha256"]).split(separator: " ")
  guard fields.count > 1, valid(String(fields[1]), "SHA256:[a-zA-Z0-9+/=]+") else {
    throw Failure("Unreadable key: " + file)
  }
  return String(fields[1])
}
func dedicated(_ p: Profile, _ store: Store, _ vault: Vault) throws -> String {
  let dir = store.sd + "/keys"
  let name = String((p.alias.isEmpty ? p.user + "-" + p.host + "-" + p.port : p.alias).prefix(150))
    .replacingOccurrences(of: "[^a-zA-Z0-9._-]", with: "_", options: .regularExpression)
  let used = Set(try decodeProfiles(store.current()).map { $0.key })
  var n = 1
  while true {
    let path = dir + "/skm-" + name + (n == 1 ? "" : "-\(n)")
    if try !used.contains(path) && info(path) == nil && info(path + ".pub") == nil
      && vault.status(path) != "Saved"
    {
      return path
    }
    n += 1
  }
}
func connection(_ p: Profile, _ identity: String? = nil, master: Bool = false) -> [String] {
  var a = [
    "-p", p.port, "-l", p.user, "-o", "ConnectTimeout=15", "-o", "ForwardAgent=no", "-o",
    "IdentitiesOnly=yes",
  ]
  if !master { a += ["-o", "ControlPath=none", "-o", "ControlMaster=no"] }
  if let identity { a += ["-i", identity] }
  return a
}
extension Profile {
  var dest: String { alias.isEmpty ? host : alias }
  func validateAlias() throws {
    try validate()
    if alias.isEmpty { return }
    let lines = try output("ssh", ["-G", alias]).components(separatedBy: "\n")
    try require(
      lines.contains("hostname " + host) && lines.contains("user " + user)
        && lines.contains("port " + port)
        && lines.contains(where: {
          $0.hasPrefix("identityfile ")
            && (String($0.dropFirst(13)) as NSString).expandingTildeInPath == key
        }), "Alias differs from saved profile. Check ssh -G \(alias).")
  }
}
func accepted(_ log: String, _ fp: String) -> Bool {
  var last = ""
  for row in log.split(separator: "\n") {
    if row.contains("Server accepts key:")
      || (last.contains("pkalg ") && row.contains("input_userauth_pk_ok: fp SHA256:"))
    {
      last = String(row)
    }
  }
  return last.split(separator: " ").contains(Substring(fp))
}
func verify(_ p: Profile, verbose: Bool = false, unlock: Bool = false, jump: String = "") throws {
  try p.validateAlias()
  let fp = try fingerprint(p.key)
  if verbose { print("Profile  \(p.id)\nKey      \(p.key)\nSHA-256  \(fp)") }
  let file = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
  try writeText("", file)
  defer { try? fm.removeItem(atPath: file) }
  let flags = [
    "-n", "-T", "-vv", "-E", file, "-o", "StrictHostKeyChecking=yes", "-o",
    "PreferredAuthentications=publickey", "-o", "CertificateFile=none", "-o",
    "FingerprintHash=sha256", "-o", "BatchMode=" + (unlock ? "no" : "yes"),
  ]
  let r = try run(
    "ssh",
    flags + (jump.isEmpty ? [] : ["-J", jump]) + connection(p, p.key) + [p.dest, "echo SSH_KEY_OK"])
  let log = try readText(file) ?? ""
  if r.status == 0 && accepted(log, fp) { return }
  let candidates = [
    "host key verification failed", "remote host identification has changed", "connection refused",
    "timed out", "could not resolve", "no route", "permission denied", "signing failed",
    "bad permissions", "no such identity",
  ]
  let reason =
    log.components(separatedBy: "\n").last { l in
      candidates.contains { l.lowercased().contains($0) }
    }
    ?? "The selected identity was not verified. Check the SSH agent, passphrase and server policy."
  throw Failure(reason)
}
func unixAudit(_ fp: String, _ mode: String) -> String {
  "MODE='\(mode)'\nEXPECTED_FP='\(fp)'\n" + auditUnix
}
func windowsCommand() -> String {
  let ps =
    #"$ErrorActionPreference='Stop'; $src=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd())); & ([ScriptBlock]::Create($src))"#
  return "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "
    + ps.data(using: .utf16LittleEndian)!.base64EncodedString()
}
