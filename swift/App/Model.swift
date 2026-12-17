import AppKit
import SwiftUI

enum Panel: String, Identifiable {
  case add, edit, replace, migrate, history, backups, review, tests, diagnostics, imports
  var id: String { rawValue }
}
enum Page: Hashable {
  case audit
  case server(String)
}
let liveStore = Store(sd: home + "/.ssh")
let liveKeys = KeyService(vault: AppleVault(), agent: SystemAgent())
let liveMigration = MigrationService(store: liveStore, keys: liveKeys, ssh: SSHTransport())

extension Preferences {
  static var current: Preferences {
    let d = UserDefaults.standard
    var value = Preferences(
      dedicated: d.object(forKey: "dedicated") as? Bool ?? true,
      protect: d.object(forKey: "protect") as? Bool ?? true,
      remember: d.object(forKey: "remember") as? Bool ?? true,
      load: d.object(forKey: "load") as? Bool ?? true, lifetime: d.integer(forKey: "lifetime"))
    value.mode = Mode(rawValue: d.string(forKey: "mode") ?? "") ?? .automation
    if value.mode == .secure {
      value.confirmUse = true
      if value.lifetime == 0 { value.lifetime = 1 }
    }
    if value.mode == .interactive { value.keepAlive = 0 }
    return value
  }
}
@MainActor final class Manager: ObservableObject {
  @Published var profiles = [Profile]()
  @Published var identities = [String: Identity]()
  @Published var page: Page? = .audit
  @Published var sheet: Panel?
  @Published var busy = false
  @Published var message = ""
  @Published var problem = ""
  @Published var filter = ""
  @Published var history = ""
  @Published var backups = [String]()
  @Published var checks = [String: Report]()
  @Published var preview: Preview?
  @Published var stopChecks = false
  @Published var actionProfile: Profile?
  func record(_ p: Profile, _ r: Report) {
    checks[p.id] = r
    saveReports()
  }
  func saveReports() {
    let values = checks
    Task.detached {
      guard let d = try? JSONEncoder().encode(values), fm.fileExists(atPath: liveStore.base) else {
        return
      }
      try? writeText(String(decoding: d, as: UTF8.self), liveStore.base + "/automation-swift.json")
    }
  }
  func copy(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
    message = "Copied to clipboard"
  }
  @Published var migrationSelection = Set<String>()
  var selected: Profile? {
    if case .server(let id) = page { return profiles.first { $0.id == id } }
    return nil
  }
  var visible: [Profile] {
    profiles.filter {
      filter.isEmpty
        || [$0.id, $0.name, $0.group, $0.alias, $0.tags].joined(separator: " ")
          .localizedCaseInsensitiveContains(filter)
    }.sorted {
      if $0.favorite != $1.favorite { return $0.favorite }
      return $0.name.localizedStandardCompare($1.name) == .orderedAscending
    }
  }
  func reload(select: String? = nil) async {
    do {
      let data = try await Task.detached {
        if try info(liveStore.pending) != nil {
          try liveStore.locked { try liveStore.restorePending() }
        }
        let ps = try decodeProfiles(liveStore.current())
        let ids = inspect(ps, liveKeys)
        let cached = (try? readText(liveStore.base + "/automation-swift.json")) ?? ""
        let reports =
          (try? JSONDecoder().decode([String: Report].self, from: Data(cached.utf8))) ?? [:]
        let log = (try? readText(liveStore.base + "/events.tsv")) ?? ""
        let backups = ((try? fm.contentsOfDirectory(atPath: liveStore.archive)) ?? []).filter {
          valid($0, "[0-9]{8}-[0-9]{6}-[0-9]+-[0-9]+")
        }.sorted(by: >)
        return (ps, ids, String(log.suffix(60000)), backups, reports)
      }.value
      profiles = data.0
      identities = data.1
      history = data.2
      backups = data.3
      let previous = checks
      checks = [:]
      for p in profiles {
        if let r = previous[p.id] ?? data.4[p.id],
          r.signature == signature(p, identities[p.id]?.fingerprintText ?? "Unknown")
        {
          checks[p.id] = r
        }
      }
      if let select { page = .server(select) } else if selected == nil { page = .audit }
    } catch { problem = String(describing: error) }
  }
  func perform(_ title: String, _ action: @escaping () throws -> String?) {
    guard !busy else { return }
    busy = true
    message = title
    Task {
      do {
        let id = try await Task.detached { try action() }.value
        checks = [:]
        saveReports()
        await reload(select: id)
        checks = [:]
        message = "Completed"
      } catch {
        problem = String(describing: error)
        message = "Needs review"
        await reload()
      }
      busy = false
    }
  }
  func diagnose(_ list: [Profile]) {
    guard !busy else { return }
    busy = true
    stopChecks = false
    Task {
      var count = 0
      for (i, p) in list.enumerated() {
        if stopChecks { break }
        message = "Checking \(i+1) of \(list.count) · \(p.name)"
        checks[p.id] = await Task.detached { liveProbe.test(p) }.value
        count += 1
      }
      await reload()
      saveReports()
      message = "Checked \(count) profile(s)"
      busy = false
    }
  }
  func connect(_ p: Profile) {
    guard !busy else { return }
    busy = true
    message = "Preparing Terminal…"
    Task {
      let prefs = Preferences.current
      do {
        try await Task.detached {
          try p.validateAlias()
          try liveKeys.prepare(p.key, prefs)
        }.value
        var url = URLComponents()
        url.scheme = "ssh"
        url.host = p.dest
        if p.alias.isEmpty {
          url.user = p.user
          url.port = Int(p.port)
        }
        guard let u = url.url,
          let terminal = NSWorkspace.shared.urlForApplication(
            withBundleIdentifier: "com.apple.Terminal")
        else { throw Failure("Cannot open Terminal.") }
        _ = try await NSWorkspace.shared.open(
          [u], withApplicationAt: terminal, configuration: NSWorkspace.OpenConfiguration())
        message = "Opened in Terminal"
      } catch {
        problem = String(describing: error)
        message = ""
      }
      busy = false
    }
  }
  func migrate(_ selection: Set<String>) {
    migrationSelection = selection
    sheet = .migrate
  }
}
struct KeySettings: View {
  @AppStorage("mode") var mode = Mode.automation.rawValue
  @AppStorage("dedicated") var dedicated = true
  @AppStorage("protect") var protect = true
  @AppStorage("remember") var remember = true
  @AppStorage("load") var load = true
  @AppStorage("lifetime") var lifetime = 0
  var body: some View {
    Form {
      Section("SSH Keys") {
        LabeledContent("Default key type", value: "Ed25519")
        Toggle("Generate a dedicated key for new servers", isOn: $dedicated)
        Toggle("Protect new keys with a passphrase", isOn: $protect)
        Toggle("Remember passphrases in Apple Keychain", isOn: $remember)
        Toggle("Automatically load keys into SSH Agent", isOn: $load)
      }
      DisclosureGroup("Advanced") {
        Picker("Default connection mode", selection: $mode) {
          ForEach(Mode.allCases, id: \.self) { m in Text(m.rawValue).tag(m.rawValue) }
        }.onChange(of: mode) { v in
          var pref = Preferences()
          pref.select(Mode(rawValue: v) ?? .automation)
          load = pref.load
          remember = pref.remember
          protect = pref.protect
          dedicated = pref.dedicated
          lifetime = pref.lifetime
        }
        LabeledContent("Dedicated keys", value: "~/.ssh/keys/")
        Picker("Agent lifetime", selection: $lifetime) {
          if mode != Mode.secure.rawValue { Text("Until logout").tag(0) }
          ForEach([1, 8, 24], id: \.self) { n in Text(n == 1 ? "1 hour" : "\(n) hours").tag(n) }
        }.disabled(!load)
        Text(
          "A saved passphrase can unlock a key again after the agent timeout. Defaults apply to new keys and newly managed profiles."
        ).font(.caption).foregroundStyle(.secondary)
      }
    }.formStyle(.grouped).frame(width: 490, height: 470)
  }
}
struct KeyOptions: View {
  @Binding var plan: KeyPlan
  @Binding var repeatText: String
  var body: some View {
    Toggle("Protect private key with passphrase", isOn: $plan.prefs.protect)
    if plan.prefs.protect {
      Toggle("Remember in Apple Keychain", isOn: $plan.prefs.remember)
      if plan.prefs.remember && plan.prefs.load {
        Picker("Passphrase", selection: $plan.automatic) {
          Text("Generate automatically").tag(true)
          Text("Enter manually").tag(false)
        }
      }
      if !plan.automatic || !plan.prefs.remember || !plan.prefs.load {
        SecureField("Passphrase", text: $plan.manual)
        SecureField("Confirm passphrase", text: $repeatText)
      }
    } else {
      Text("This private key will be stored without encryption.").font(.caption).foregroundStyle(
        .secondary)
    }
  }
}
func validated(_ options: Deployment, _ repeated: String) throws -> Deployment {
  var copy = options
  if copy.plan.choice == .generate {
    if !copy.plan.prefs.protect {
      copy.plan.prefs.remember = false
    } else if !copy.plan.prefs.remember || !copy.plan.prefs.load || !copy.plan.automatic {
      copy.plan.automatic = false
      try require(
        !copy.plan.manual.isEmpty && copy.plan.manual == repeated, "Enter matching passphrases.")
    }
  }
  return copy
}
func pickKey() -> String? {
  let dialog = NSOpenPanel()
  dialog.directoryURL = URL(fileURLWithPath: liveStore.sd)
  dialog.showsHiddenFiles = true
  dialog.canChooseDirectories = false
  dialog.allowsMultipleSelection = false
  return dialog.runModal() == .OK ? dialog.url?.path : nil
}
struct Editor: View {
  @ObservedObject var model: Manager
  let mode: Panel
  let old: Profile?
  @LocalState var profile: Profile
  @LocalState var options: Deployment
  @LocalState private var repeated = ""
  @LocalState private var warning = ""
  @LocalState private var confirmed = false
  @LocalState private var advanced = false
  @LocalState private var saving = false
  @LocalState private var phase = ""
  @Environment(\.dismiss) var dismiss
  init(model: Manager, mode: Panel) {
    self.model = model
    self.mode = mode
    let previous = mode == .add ? nil : model.selected
    old = previous
    _profile = State(
      initialValue: previous
        ?? Profile(host: "", port: "22", user: NSUserName(), key: "", alias: ""))
    var plan = KeyPlan(prefs: .current)
    if !plan.prefs.dedicated && mode == .add { plan.choice = .standard }
    _options = State(initialValue: Deployment(plan: plan))
  }
  var title: String {
    mode == .add ? "Add Server" : mode == .edit ? "Edit Server" : "Set a New Key"
  }
  var body: some View {
    VStack(spacing: 0) {
      HStack {
        Label(title, systemImage: mode == .replace ? "key" : "server.rack").font(.title2.bold())
        Spacer()
      }.padding(20)
      Form {
        if mode != .replace {
          Section {
            TextField("Server Name", text: $profile.description, prompt: Text("Production Web"))
            TextField("Hostname / IP", text: $profile.host, prompt: Text("192.0.2.10"))
            TextField("Username", text: $profile.user)
            TextField("Port", text: $profile.port)
            TextField("SSH Alias", text: $profile.alias, prompt: Text("Automatic"))
          }
        } else {
          LabeledContent("Server", value: profile.id)
        }
        if mode != .edit {
          VStack(alignment: .leading, spacing: 6) {
            if options.plan.choice == .generate {
              Label("Dedicated SSH key", systemImage: "key.fill")
            }
            if options.plan.prefs.protect && options.plan.prefs.remember
              && options.plan.choice == .generate
            {
              Label("Apple Keychain protection", systemImage: "lock.shield.fill")
            }
            Label(
              options.plan.prefs.mode == .automation
                ? "Automation optimized" : options.plan.prefs.mode.rawValue,
              systemImage: "checkmark.circle.fill")
          }.font(.callout).foregroundStyle(.secondary)
        }
        DisclosureGroup("Advanced", isExpanded: $advanced) {
          if mode != .edit {
            AdvancedOptions(prefs: $options.plan.prefs)

            Picker("Identity", selection: $options.plan.choice) {
              ForEach(KeyChoice.allCases, id: \.self) { x in Text(x.rawValue).tag(x) }
            }
            if options.plan.choice == .generate {
              KeyOptions(plan: $options.plan, repeatText: $repeated)
            }
            if options.plan.choice == .existing {
              HStack {
                Text(profile.key.isEmpty ? "Select a private key" : profile.key).lineLimit(1)
                  .truncationMode(.middle)
                Spacer()
                Button("Choose…") { if let f = pickKey() { profile.key = f } }
              }
            }
            Toggle("Sign in with a server password", isOn: $options.password)
            if !options.password {
              HStack {
                Text(options.loginKey.isEmpty ? "Automatic login identity" : options.loginKey)
                  .lineLimit(1)
                Spacer()
                Button("Choose Login Key…") { if let f = pickKey() { options.loginKey = f } }
              }
            }
            Toggle("Use shared Windows administrator file", isOn: $options.shared).help(
              "May grant access as other admin accounts on this server.")
          }
          if mode != .replace {
            TextField("Group", text: $profile.group)
            TextField("Tags", text: $profile.tags)
            Toggle("Favorite", isOn: $profile.favorite)
          }
        }
      }.formStyle(.grouped).disabled(saving)
      if !warning.isEmpty {
        Text(warning).font(.callout).foregroundStyle(.orange).padding(10).textSelection(.enabled)
      }
      HStack {
        if saving {
          ProgressView().controlSize(.small)
          Text(phase)
        }
        Spacer()
        Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
        Button(mode == .edit ? "Save" : title) {
          if mode == .add { save() } else { confirmed = true }
        }.keyboardShortcut(.defaultAction)
      }.padding(16).disabled(saving)
    }.frame(width: 525, height: 620).interactiveDismissDisabled(saving).confirmationDialog(
      "Update this profile and its SSH configuration?", isPresented: $confirmed,
      titleVisibility: .visible
    ) { Button("Apply Changes") { save() } }
  }
  func save() {
    let p = profile
    let old = old
    let editing = mode == .edit
    do {
      let config = editing ? options : try validated(options, repeated)
      saving = true
      warning = ""
      phase = "Preparing…"
      Task {
        do {
          let saved = try await Task.detached {
            if editing {
              let state = try liveStore.current()
              let next = try updating(state, old: old, new: p)
              try liveStore.commit(state, next) { try p.validateAlias() }
              return p
            }
            return try liveMigration.deploy(p, old: old, options: config) { value in
              DispatchQueue.main.async { phase = value }
            }.profile
          }.value
          await model.reload(select: saved.id)
          if !editing {
            phase = "Testing automation access"
            let report = await Task.detached { liveProbe.test(saved) }.value
            model.record(saved, report)
          }
          model.message = editing ? "Profile saved" : "Key verified • \(saved.name)"
          dismiss()
        } catch {
          warning = String(describing: error)
          advanced = true
        }
        saving = false
      }
    } catch {
      warning = String(describing: error)
      advanced = true
    }
  }
}
typealias LocalState<T> = SwiftUI.State<T>
