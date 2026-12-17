import AppKit
import SwiftUI
import UniformTypeIdentifiers

func previewChanges(_ before: FileState, _ after: FileState, _ targets: [Profile], _ title: String)
  throws -> Preview
{
  let temporary = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
  try directory(temporary)
  defer { try? fm.removeItem(atPath: temporary) }
  var detail = title + "\n\n"
  if let cfg = after["cfg"] {
    let path = temporary + "/config"
    try writeText(cfg, path)
    for p in targets where !p.alias.isEmpty {
      let effective = try output("ssh", ["-G", "-F", path, p.alias]).components(separatedBy: "\n")
      try require(
        effective.contains("hostname " + p.host) && effective.contains("port " + p.port)
          && effective.contains("user " + p.user), "Conflicting SSH directives for \(p.alias).")
    }
  }
  for k in ["cfg", "reg", "meta"] where before[k] != after[k] {
    let a = temporary + "/before"
    let b = temporary + "/after"
    try writeText(before[k] ?? "", a)
    try writeText(after[k] ?? "", b)
    let r = try run("diff", ["-U", "0", a, b])
    try require(r.status == 1, "Cannot compare changes.")
    detail +=
      ["reg": "Server registry", "cfg": "SSH config", "meta": "Profile metadata"][k]! + "\n"
      + r.text.split(separator: "\n").dropFirst(2).joined(separator: "\n") + "\n\n"
  }
  try require(before != after, "These settings are already applied.")
  return Preview(before: before, after: after, summary: detail, targets: targets)
}
func importedProfiles(_ path: String) throws -> [Profile] {
  let text = try String(contentsOfFile: path, encoding: .utf8)
  if path.lowercased().hasSuffix(".json") {
    let rows = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: Any]]
    guard let rows else { throw Failure("Expected a JSON array of profiles.") }
    return try rows.map { row in
      var p = Profile(
        host: row["host"] as? String ?? "",
        port: row["port"].map { String(describing: $0) } ?? "22",
        user: row["user"] as? String ?? "", key: row["key"] as? String ?? "",
        alias: row["alias"] as? String ?? "")
      p.description = row["description"] as? String ?? ""
      p.group = row["group"] as? String ?? ""
      p.tags = row["tags"] as? String ?? ""
      p.favorite = row["favorite"] as? Bool ?? false
      try p.validate()
      return p
    }
  }
  return try text.split(whereSeparator: \.isNewline).compactMap { line in
    var fields = [""]
    var quoted = false
    var it = line.makeIterator()
    while let ch = it.next() {
      if ch == "\"" && path.lowercased().hasSuffix(".csv") {
        if quoted {
          var look = it
          if look.next() == "\"" {
            fields[fields.count - 1].append(ch)
            it = look
            continue
          }
        }
        quoted.toggle()
      } else if !quoted && ch == (path.lowercased().hasSuffix(".csv") ? "," : "\t") {
        fields.append("")
      } else {
        fields[fields.count - 1].append(ch)
      }
    }
    guard !quoted, fields.count >= 4 else { throw Failure("Invalid profile row.") }
    if fields[0] == "host" && fields[1] == "port" { return nil }
    fields += Array(repeating: "", count: 5)
    var p = Profile(
      host: fields[0], port: fields[1], user: fields[2], key: fields[3], alias: fields[4])
    p.description = fields[5]
    p.group = fields[6]
    p.tags = fields[7]
    p.favorite = fields[8] == "true"
    try p.validate()
    return p
  }
}
extension Manager {
  func review(_ create: @escaping () throws -> Preview) {
    busy = true
    message = "Preparing local preview…"
    Task {
      do {
        preview = try await Task.detached { try create() }.value
        sheet = .review
      } catch { problem = String(describing: error) }
      busy = false
      message = ""
    }
  }
  func optimize(_ list: [Profile]) {
    review {
      let before = try liveStore.current()
      var after = before
      var targets = [Profile]()
      for p in list {
        var new = p
        new.alias = p.suggestedAlias
        after = try updating(after, old: p, new: new, preferences: Preferences())
        try preflight(after, new, Preferences())
        targets.append(new)
      }
      return try previewChanges(
        before, after, targets, "Optimize for Automation • Existing keys will stay in place.")
    }
  }
  func importFile() {
    let panel = NSOpenPanel()
    panel.allowedContentTypes = [.json, .commaSeparatedText, .tabSeparatedText, .plainText]
    guard panel.runModal() == .OK, let path = panel.url?.path else { return }
    let prefs = Preferences.current
    review {
      let old = try liveStore.current()
      var next = old
      var added = [Profile]()
      for var p in try importedProfiles(path) {
        if try decodeProfiles(next).contains(where: { $0.id == p.id }) { continue }
        p.alias = p.suggestedAlias
        next = try updating(next, old: nil, new: p, preferences: prefs)
        try preflight(next, p, prefs)
        added.append(p)
      }
      return try previewChanges(
        old, next, added,
        "Import \(added.count) profile(s) • Existing key paths retained. Use migration to provision dedicated keys."
      )
    }
  }
  func exportFile() {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "SSH Profiles.json"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    let list = profiles
    perform("Exporting…") {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
      try encoder.encode(list).write(to: url, options: .atomic)
      return nil
    }
  }
}
struct HealthLabel: View {
  let report: Report?
  var body: some View {
    TimelineView(.periodic(from: .now, by: 60)) { context in
      let h = report?.health(context.date) ?? .unknown
      Label(h.rawValue, systemImage: h.symbol).font(.caption.weight(.medium)).foregroundStyle(
        h.color)
    }
  }
}
struct Shortcuts: View {
  @ObservedObject var m: Manager
  let p: Profile
  var body: some View {
    Group {
      Button("Copy SSH Command") { m.copy("ssh " + p.alias) }
      Button("Copy SSH Alias") { m.copy(p.alias) }
      Button("Copy for Codex") { m.copy(p.codex) }
    }.disabled(p.alias.isEmpty)
    Divider()
    Button("Test Automation Access") { m.diagnose([p]) }
    Button("Open in Terminal") { m.connect(p) }
    Button("Connection Diagnostics") {
      m.actionProfile = p
      m.sheet = .diagnostics
      m.diagnose([p])
    }
    Divider()
    Button("Review Automation Settings…") { m.optimize([p]) }
    Button("Edit Server…") {
      m.page = .server(p.id)
      m.sheet = .edit
    }
    Button("Set a New Key…") {
      m.page = .server(p.id)
      m.sheet = .replace
    }
    Button("Remove Profile…", role: .destructive) {
      m.review {
        let old = try liveStore.current()
        return try previewChanges(
          old, updating(old, old: p, new: nil, editConfig: false), [],
          "Remove \(p.name) from the registry? SSH config and all keys will remain unchanged.")
      }
    }
  }
}
struct Surface<Content: View>: View {
  let title: String, icon: String, content: Content
  init(_ title: String, _ icon: String, @ViewBuilder content: () -> Content) {
    self.title = title
    self.icon = icon
    self.content = content()
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Label(title, systemImage: icon).font(.headline)
      content
    }.padding(18).frame(maxWidth: .infinity, alignment: .leading).background(
      .background, in: RoundedRectangle(cornerRadius: 13)
    ).overlay(RoundedRectangle(cornerRadius: 13).stroke(.quaternary))
  }
}
struct ServerView: View {
  @ObservedObject var m: Manager
  let p: Profile
  var id: Identity { m.identities[p.id] ?? Identity() }
  var result: Report? { m.checks[p.id] }
  var body: some View {
    VStack(alignment: .leading, spacing: 18) {
      HStack {
        Image(systemName: "server.rack").font(.system(size: 26)).foregroundStyle(.teal).frame(
          width: 52, height: 52
        ).background(.teal.opacity(0.13), in: RoundedRectangle(cornerRadius: 13))
        VStack(alignment: .leading, spacing: 5) {
          Text(p.name).font(.title.bold())
          Text(p.id).foregroundStyle(.secondary).textSelection(.enabled)
        }
        Spacer()
        Menu {
          Shortcuts(m: m, p: p)
        } label: {
          Image(systemName: "ellipsis.circle")
        }.menuStyle(.borderlessButton).fixedSize()
      }
      HStack {
        Button {
          m.copy(p.codex)
        } label: {
          Label("Copy for Codex", systemImage: "doc.on.doc")
        }.buttonStyle(.borderedProminent).disabled(p.alias.isEmpty)
        Button {
          m.connect(p)
        } label: {
          Label("Open in Terminal", systemImage: "terminal")
        }
        Button("Edit") { m.sheet = .edit }
      }.controlSize(.large)
      if p.alias.isEmpty {
        Button("Review SSH alias and automation settings…") { m.optimize([p]) }
      } else {
        HStack {
          Text("ssh " + p.alias).font(.system(.body, design: .monospaced)).textSelection(.enabled)
          Spacer()
          Button("Copy SSH Command") { m.copy("ssh " + p.alias) }.buttonStyle(.link)
        }.padding(12).background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
      }
      Surface("Automation Readiness", "bolt.horizontal.circle") {
        HStack {
          HealthLabel(report: result)
          Spacer()
          if let r = result {
            Text(r.date, format: .dateTime.month().day().hour().minute()).foregroundStyle(
              .secondary
            ).font(.caption)
          }
        }
        Text(result?.summary ?? "Verify this profile with a fresh, noninteractive SSH connection.")
          .textSelection(.enabled)
        HStack {
          Button("Test Automation Access") { m.diagnose([p]) }
          Button("Connection Diagnostics") {
            m.actionProfile = p
            m.sheet = .diagnostics
            m.diagnose([p])
          }
        }
        Text(
          "System SSH results do not guarantee network access inside a particular Codex environment."
        ).font(.caption).foregroundStyle(.secondary)
      }
      Surface("SSH Key", "key.horizontal") {
        LabeledContent("Type", value: id.type)
        LabeledContent("Usage", value: id.usage)
        LabeledContent("Protection", value: id.protectionText)
        LabeledContent("Keychain", value: id.keychain).help(
          "Saved refers to the app recovery entry. Check Diagnostics for agent-free SSH access.")
        LabeledContent("SSH Agent", value: id.agent)
        DisclosureGroup("Show Details") {
          VStack(alignment: .leading, spacing: 8) {
            Text(id.fingerprintText).font(.system(.caption, design: .monospaced))
            Text(p.key)
            Text("Permissions • " + id.permissions)
            ForEach(id.related, id: \.self) { Text($0) }
          }.frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled).padding(.top, 6)
        }
        HStack {
          Button("Set a New Key…") { m.sheet = .replace }
          Button("Review Automation Settings…") { m.optimize([p]) }
        }
      }
    }
  }
}
struct Dashboard: View {
  @ObservedObject var m: Manager
  var shared: [Profile] { m.profiles.filter { (m.identities[$0.id]?.related.count ?? 0) > 1 } }
  var body: some View {
    VStack(alignment: .leading, spacing: 18) {
      HStack {
        VStack(alignment: .leading, spacing: 6) {
          Text("Workspace").font(.largeTitle.bold())
          Text("System SSH for Codex and Terminal").foregroundStyle(.secondary)
        }
        Spacer()
        Button {
          m.sheet = .add
        } label: {
          Label("Add Server", systemImage: "plus")
        }.buttonStyle(.borderedProminent).controlSize(.large)
      }
      if m.profiles.isEmpty {
        VStack(spacing: 16) {
          Image(systemName: "key.horizontal.fill").font(.system(size: 43)).foregroundStyle(.teal)
          Text("Add your first server").font(.title2.bold())
          Text(
            "Create a dedicated key, save its passphrase in Apple Keychain and verify automation access."
          ).foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 355)
          Button("Import Profiles…") { m.importFile() }
        }.frame(maxWidth: .infinity).padding(.vertical, 68)
      } else {
        Surface("Automation Readiness", "bolt.horizontal.circle") {
          HStack {
            Text("\(m.profiles.count) servers").font(.title2.bold())
            Spacer()
            Button("Test Selected…") { m.sheet = .tests }
            Button("Test All") { m.diagnose(m.profiles) }
          }
          Text("Readiness expires after one hour. No background connections are kept open.").font(
            .caption
          ).foregroundStyle(.secondary)
        }
        Surface("Local Key Audit", "key.viewfinder") {
          Text(
            shared.isEmpty
              ? "No shared fingerprints detected."
              : "\(shared.count) profiles use a key shared with another profile."
          ).font(.headline)
          Text(
            "A shared key can be intentional. Separate keys let you rotate access independently."
          ).foregroundStyle(.secondary)
          HStack {
            Button("Create Dedicated Keys…") { m.migrate(Set(shared.map { $0.id })) }
            Button("Review Automation Settings…") { m.optimize(m.profiles) }
          }
          ForEach(m.profiles) { p in
            Divider()
            let identity = m.identities[p.id] ?? Identity()
            HStack {
              VStack(alignment: .leading) {
                Text(p.name).bold()
                Text(
                  [identity.usage, identity.protectionText, identity.permissions].joined(
                    separator: " · ")
                ).font(.caption).foregroundStyle(.secondary)
              }
              Spacer()
              Button("Review") { m.page = .server(p.id) }.buttonStyle(.link)
            }
          }
        }
      }
    }
  }
}
