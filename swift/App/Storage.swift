import CryptoKit
import Darwin
import Foundation

struct Failure: Error, CustomStringConvertible {
  let description: String
  init(_ text: String) { description = text }
}
func require(_ ok: Bool, _ message: String) throws { if !ok { throw Failure(message) } }
let fm = FileManager.default
let home = fm.homeDirectoryForCurrentUser.path
func clean(_ s: String) -> Bool {
  !s.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) }
}
func valid(_ s: String, _ pattern: String) -> Bool {
  clean(s) && s.range(of: "^(?:" + pattern + ")$", options: .regularExpression) != nil
}
func info(_ path: String) throws -> stat? {
  var st = stat()
  if lstat(path, &st) == 0 { return st }
  if errno == ENOENT { return nil }
  throw Failure("Cannot inspect \(path)")
}
func directory(_ path: String) throws {
  if try info(path) == nil {
    try fm.createDirectory(
      atPath: path, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
  }
  guard let st = try info(path), st.st_uid == getuid(), st.st_mode & S_IFMT == S_IFDIR,
    st.st_mode & 0o022 == 0
  else { throw Failure("Unsafe directory: \(path)") }
}
func readText(_ p: String) throws -> String? {
  guard let st = try info(p) else { return nil }
  try require(
    st.st_mode & S_IFMT == S_IFREG && st.st_uid == getuid() && st.st_nlink == 1, "Unsafe file: \(p)"
  )
  return try String(contentsOfFile: p, encoding: .utf8)
}
func writeText(_ s: String?, _ path: String) throws {
  _ = try readText(path)
  if let s {
    try Data(s.utf8).write(to: URL(fileURLWithPath: path), options: .atomic)
    try require(chmod(path, 0o600) == 0, "Cannot set file permissions")
  } else if fm.fileExists(atPath: path) {
    try fm.removeItem(atPath: path)
  }
}
struct Profile: Codable, Equatable {
  var host: String, port: String, user: String, key: String, alias: String
  var description = "", group = "", tags = "", favorite = false
  var name: String { description.isEmpty ? (alias.isEmpty ? host : alias) : description }
  var id: String { "\(user)@\(host):\(port)" }
  var label: String { (favorite ? "★ " : "") + (alias.isEmpty ? "" : alias + "  ·  ") + id }
  var row: String { [host, port, user, key, alias].joined(separator: "\t") }
  var meta: String { [id, description, group, tags, String(favorite)].joined(separator: "\t") }
  func validate() throws {
    try require(
      valid(host, "[a-zA-Z0-9._:][a-zA-Z0-9._:-]*")
        && valid(user, #"[a-zA-Z0-9_.][a-zA-Z0-9_.-]*(?:[\\@][a-zA-Z0-9_.-]+)?"#)
        && valid(port, "[1-9][0-9]{0,4}") && (Int(port) ?? 65536) <= 65535,
      "Invalid connection details")
    try require(
      alias.isEmpty || (valid(alias, "[a-zA-Z0-9_][a-zA-Z0-9_.:-]*") && Int(alias) == nil),
      "Invalid SSH alias")
    try require(
      key.hasPrefix("/") && !key.contains("%") && !key.contains("$") && !key.hasSuffix(".pub")
        && [key, description, group, tags].allSatisfy(clean), "Invalid key path or metadata")
  }
}
typealias FileState = [String: String]
func decodeProfiles(_ state: FileState) throws -> [Profile] {
  var meta = [String: [String]]()
  var profiles = [Profile]()
  for row in (state["meta"] ?? "").split(separator: "\n") {
    let f = String(row).components(separatedBy: "\t")
    try require(f.count == 5, "Invalid profile metadata")
    meta[f[0]] = f
  }
  for row in (state["reg"] ?? "").split(separator: "\n") {
    let f = String(row).components(separatedBy: "\t")
    try require((4...5).contains(f.count), "Invalid registry row")
    var p = Profile(host: f[0], port: f[1], user: f[2], key: f[3], alias: f.count == 5 ? f[4] : "")
    if let m = meta[p.id] {
      p.description = m[1]
      p.group = m[2]
      p.tags = m[3]
      p.favorite = m[4] == "true"
    }
    try p.validate()
    try require(
      !profiles.contains {
        $0.id == p.id || (!p.alias.isEmpty && $0.alias.lowercased() == p.alias.lowercased())
      }, "Duplicate profile or alias")
    profiles.append(p)
  }
  return profiles
}
func updating(
  _ state: FileState, old: Profile?, new: Profile?, editConfig: Bool = true,
  preferences: Preferences? = nil
) throws -> FileState {
  var out = state
  var profiles = try decodeProfiles(state)
  if let old {
    guard let i = profiles.firstIndex(of: old) else {
      throw Failure("Profile changed. Reload the list.")
    }
    profiles.remove(at: i)
  }
  if let new {
    try new.validate()
    profiles.append(new)
  }
  out["reg"] = profiles.map { $0.row + "\n" }.joined()
  out["meta"] = profiles.map { $0.meta + "\n" }.joined()
  _ = try decodeProfiles(out)
  if editConfig && (old?.row != new?.row || preferences != nil) {
    let a = old?.alias ?? ""
    let b = new?.alias ?? ""
    if !a.isEmpty || !b.isEmpty {
      var lines = (state["cfg"] ?? "").components(separatedBy: "\n")
      var start: Int?
      var end = lines.count
      var first = lines.count
      for (i, line) in lines.enumerated() {
        let fields = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
          .split { $0 == " " || $0 == "\t" || $0 == "=" }.map {
            $0.lowercased().replacingOccurrences(of: "\"", with: "")
          }
        guard let kw = fields.first, ["host", "match"].contains(kw) else { continue }
        first = min(first, i)
        if start != nil && end == lines.count { end = i }
        if kw == "host" {
          if !a.isEmpty && fields.dropFirst().contains(a.lowercased()) {
            try require(start == nil && fields.count == 2, "Ambiguous Host block")
            start = i
          } else if !b.isEmpty && fields.dropFirst().contains(b.lowercased()) {
            throw Failure("Alias already exists. Import it or choose another alias.")
          }
        }
      }
      try require(a.isEmpty || start != nil, "Original Host block missing")
      let pos = start ?? first
      if let start {
        var keys = 0
        var retained = [String]()
        for line in lines[(start + 1)..<end] {
          let kw = line.split { $0 == " " || $0 == "\t" || $0 == "=" }.first?.lowercased() ?? ""
          if kw == "identityfile" { keys += 1 }
          if let pref = preferences {
            let managed = try pref.directives().compactMap {
              $0.split(separator: " ").first?.lowercased()
            }
            if managed.contains(kw) { continue }
          }
          if !["hostname", "user", "identityfile", "identitiesonly", "port"].contains(kw) {
            try require(
              !b.isEmpty || kw.isEmpty || kw.hasPrefix("#"),
              "Custom SSH directives found. Keep the alias or edit it manually.")
            retained.append(line)
          }
        }
        try require(keys <= 1, "Multiple IdentityFile directives")
        lines.replaceSubrange(start..<end, with: retained)
      }
      if let p = new, !b.isEmpty {
        let path = p.key.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(
          of: "\"", with: "\\\"")
        let extra = try preferences?.directives() ?? []
        lines.insert(
          contentsOf: [
            "Host " + b, "    HostName " + p.host, "    User " + p.user, "    Port " + p.port,
            "    IdentityFile \"" + path + "\"", "    IdentitiesOnly yes",
          ] + extra, at: pos)
      }
      out["cfg"] = lines.joined(separator: "\n") + (lines.last == "" ? "" : "\n")
    }
  }
  return out
}
struct Store {
  let sd: String
  var base: String { sd + "/ssh-key-manager" }
  var archive: String { base + "/archives-v4" }
  var lock: String { sd + "/.ssh-key-setup.lock" }
  var pending: String { base + "/pending-v4" }
  var files: FileState {
    [
      "reg": sd + "/ssh-key-setup-registry.tsv", "cfg": sd + "/config",
      "meta": base + "/profiles.tsv",
    ]
  }
  func current() throws -> FileState { try files.compactMapValues { try readText($0) } }
  func manifest(_ s: FileState) -> String {
    ["reg", "cfg", "meta"].map { k in
      let digest =
        s[k].map { SHA256.hash(data: Data($0.utf8)).map { String(format: "%02x", $0) }.joined() }
        ?? "absent"
      return "\(k) \(digest)\n"
    }.joined()
  }
  func snapshot(_ state: FileState, _ dir: String) throws {
    try fm.createDirectory(
      atPath: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    for (k, v) in state { try writeText(v, dir + "/" + k) }
    try writeText(manifest(state), dir + "/sums")
  }
  func load(_ dir: String) throws -> FileState {
    guard let st = try info(dir), st.st_mode & S_IFMT == S_IFDIR && st.st_uid == getuid() else {
      throw Failure("Invalid backup directory")
    }
    var s = FileState()
    for k in files.keys { s[k] = try readText(dir + "/" + k) }
    try require(try readText(dir + "/sums") == manifest(s), "Invalid backup checksum")
    return s
  }
  func locked(_ body: () throws -> Void) throws {
    for dir in [sd, base, archive] { try directory(dir) }
    let node = ProcessInfo.processInfo.hostName
    if mkdir(lock, 0o700) != 0 {
      try directory(lock)
      let owner = try readText(lock + "/owner.tsv") ?? ""
      let f = owner.trimmingCharacters(in: .newlines).components(separatedBy: "\t")
      guard f.count == 2, let pid = Int32(f[0]), pid > 0, f[1] == node, kill(pid, 0) != 0,
        errno == ESRCH, mkdir(lock + "/reclaim", 0o700) == 0
      else { throw Failure("Another writer or unknown lock: " + lock) }
      try require(try readText(lock + "/owner.tsv") == owner, "Lock changed")
      try fm.moveItem(atPath: lock, toPath: base + "/stale-" + UUID().uuidString)
      try require(mkdir(lock, 0o700) == 0, "Writer busy")
    }
    defer {
      unlink(lock + "/owner.tsv")
      rmdir(lock)
    }
    try writeText("\(getpid())\t\(node)\n", lock + "/owner.tsv")
    try body()
  }
  func restorePending() throws {
    guard let st = try info(pending) else { return }
    try require(st.st_mode & S_IFMT == S_IFDIR && st.st_uid == getuid(), "Unsafe journal")
    let before = try load(pending + "/before")
    let after = try load(pending + "/after")
    let now = try current()
    for k in files.keys where before[k] != after[k] {
      try require(now[k] == before[k] || now[k] == after[k], "External edit. Review " + pending)
    }
    for (k, path) in files where before[k] != after[k] && now[k] != before[k] {
      try writeText(before[k], path)
    }
    try finish()
  }
  func finish() throws {
    let done = base + "/completed-" + UUID().uuidString
    try fm.moveItem(atPath: pending, toPath: done)
    try? fm.removeItem(atPath: done)
  }
  func backup(_ s: FileState) throws {
    let d = DateFormatter()
    d.locale = Locale(identifier: "en_US_POSIX")
    d.dateFormat = "yyyyMMdd-HHmmss"
    let name = d.string(from: Date()) + "-\(getpid())-\(Int.random(in:100000...999999))"
    try snapshot(s, archive + "/" + name)
    print("Backup saved · " + name)
  }
  func commit(_ old: FileState, _ new: FileState, verify: () throws -> Void = {}) throws {
    try locked {
      try restorePending()
      try require(try current() == old, "Settings changed. Reload the profiles.")
      _ = try decodeProfiles(new)
      if old == new {
        try verify()
        return
      }
      let tmp = base + "/stage-" + UUID().uuidString
      try directory(tmp)
      defer { try? fm.removeItem(atPath: tmp) }
      try snapshot(old, tmp + "/before")
      try snapshot(new, tmp + "/after")
      if new["cfg"] != old["cfg"], new["cfg"] != nil {
        _ = try output("ssh", ["-G", "-F", tmp + "/after/cfg", "localhost"])
      }
      try backup(old)
      try fm.moveItem(atPath: tmp, toPath: pending)
      do {
        for k in ["cfg", "reg", "meta"] where old[k] != new[k] {
          let path = files[k]!
          try require(try readText(path) == old[k], "External change to " + path)
          try writeText(new[k], path)
        }
        try verify()
        try require(try current() == new, "Unexpected changes during commit")
        try finish()
      } catch {
        try restorePending()
        throw error
      }
    }
  }
  func log(_ action: String, _ target: String, _ result: String = "OK") {
    let text =
      [ISO8601DateFormatter().string(from: Date()), action, target, result].joined(separator: "\t")
      + "\n"
    guard (try? directory(sd)) != nil, (try? directory(base)) != nil else { return }
    let fd = open(base + "/events.tsv", O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { return }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_uid == getuid(), st.st_nlink == 1,
      st.st_mode & S_IFMT == S_IFREG
    else { return }
    _ = text.withCString { Darwin.write(fd, $0, strlen($0)) }
  }
}
