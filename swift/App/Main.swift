import Darwin
import SwiftUI
import UniformTypeIdentifiers

struct Auxiliary: View {
  @ObservedObject var m: Manager
  let panel: Panel
  @LocalState private var marked = Set<String>()
  @LocalState private var confirm = false
  @Environment(\.dismiss) var dismiss
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      switch panel {
      case .tests:
        Text("Test Automation Access").font(.title2.bold())
        List(m.profiles) { p in
          Toggle(
            p.label,
            isOn: Binding(
              get: { marked.contains(p.id) },
              set: { v in if v { marked.insert(p.id) } else { marked.remove(p.id) } })
          ).toggleStyle(.checkbox)
        }
      case .review:
        Text("Review Local Changes").font(.title2.bold())
        ScrollView {
          Text(m.preview?.summary ?? "").font(.system(.caption, design: .monospaced)).textSelection(
            .enabled
          ).frame(maxWidth: .infinity, alignment: .leading)
        }
      case .diagnostics:
        if let p = m.actionProfile {
          let r = m.checks[p.id]
          Text("Connection Diagnostics").font(.title2.bold())
          Text(p.id).foregroundStyle(.secondary)
          if m.busy { ProgressView().controlSize(.small) }
          HealthLabel(report: r)
          Text(r?.summary ?? "Checking…").textSelection(.enabled)
          Divider()
          LabeledContent("SSH Agent", value: r?.agent ?? "Unknown")
          LabeledContent("Keychain", value: r?.keychain ?? "Unknown")
          LabeledContent("Noninteractive sudo", value: r?.sudo ?? "Unknown")
          Text(
            "The sudo probe checks only /usr/bin/true. Other commands can have different permissions. Codex network permissions are separate."
          ).font(.caption).foregroundStyle(.secondary)
        }
      case .backups:
        Text("Local Backups").font(.title2.bold())
        Text(
          "Backups cover profiles, metadata and SSH config. Remote changes and private keys are excluded."
        ).foregroundStyle(.secondary)
        Button("Create Backup") {
          dismiss()
          m.perform("Creating backup…") {
            try liveStore.locked { try liveStore.backup(liveStore.current()) }
            return nil
          }
        }
        List(m.backups, id: \.self) { name in
          HStack {
            Text(name)
            Spacer()
            Button("Review Restore…") {
              dismiss()
              m.review {
                try previewChanges(
                  liveStore.current(), liveStore.load(liveStore.archive + "/" + name), [],
                  "Restore local settings from " + name + "?")
              }
            }
          }
        }
      default:
        Text("Activity History").font(.title2.bold())
        ScrollView {
          Text(
            m.history.isEmpty
              ? "No recorded activity."
              : m.history.split(separator: "\n").reversed().joined(separator: "\n")
          ).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
        }
      }
      Spacer()
      HStack {
        Spacer()
        Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
        if panel == .tests {
          Button("Test \(marked.count)") {
            dismiss()
            m.diagnose(m.profiles.filter { marked.contains($0.id) })
          }.disabled(marked.isEmpty).keyboardShortcut(.defaultAction)
        }
        if panel == .review, let change = m.preview {
          Button("Apply Changes") {
            dismiss()
            m.perform("Updating…") {
              try liveStore.commit(change.before, change.after) {
                for p in change.targets { try p.validateAlias() }
              }
              return change.targets.first?.id
            }
          }.keyboardShortcut(.defaultAction)
        }
      }
    }.padding(24).frame(width: 585, height: 475)
  }
}
struct RootView: View {
  @StateObject private var m = Manager()
  var body: some View {
    NavigationSplitView {
      List(selection: $m.page) {
        Label("Workspace", systemImage: "square.grid.2x2").tag(Page.audit)
        Section("Servers") {
          ForEach(m.visible) { p in
            HStack {
              Image(systemName: p.favorite ? "star.fill" : "server.rack").foregroundStyle(
                p.favorite ? Color.orange : Color.secondary)
              VStack(alignment: .leading, spacing: 3) {
                Text(p.name).lineLimit(1)
                HealthLabel(report: m.checks[p.id])
              }
            }
            .padding(.vertical, 4).tag(Page.server(p.id)).contextMenu { Shortcuts(m: m, p: p) }
          }
        }
      }.disabled(m.busy).listStyle(.sidebar).searchable(text: $m.filter, prompt: "Search servers")
        .navigationSplitViewColumnWidth(min: 215, ideal: 252, max: 365)
    } detail: {
      ScrollView {
        Group { if let p = m.selected { ServerView(m: m, p: p).id(p.id) } else { Dashboard(m: m) } }
          .padding(26).frame(maxWidth: 855)
      }.frame(maxWidth: .infinity).background(Color(nsColor: .windowBackgroundColor))
        .safeAreaInset(edge: .bottom) {
          HStack {
            if m.busy { ProgressView().controlSize(.small) }
            Text(m.message.isEmpty ? "Local workspace" : m.message).font(.caption).foregroundStyle(
              .secondary)
            Spacer()
            if m.busy && m.message.hasPrefix("Checking") {
              Button("Stop After Current") { m.stopChecks = true }
            }
          }.padding(10).background(.bar)
        }
    }
    .toolbar {
      ToolbarItemGroup {
        Button {
          m.sheet = .add
        } label: {
          Label("Add Server", systemImage: "plus")
        }.keyboardShortcut("n")
        Button {
          m.page = .audit
          Task { await m.reload() }
        } label: {
          Label("Local Key Audit", systemImage: "key")
        }.help("Refresh the local key audit")
        Menu {
          Button("Test Selected Servers…") { m.sheet = .tests }
          Button("Test All Servers") { m.diagnose(m.profiles) }
          Button("Create Dedicated Keys…") {
            m.migrate(
              Set(m.profiles.filter { (m.identities[$0.id]?.related.count ?? 0) > 1 }.map { $0.id })
            )
          }
          Divider()
          Button("Import Profiles…") { m.importFile() }
          Button("Export Profiles…") { m.exportFile() }
          Button("Backups…") { m.sheet = .backups }
          Button("Activity History…") { m.sheet = .history }
        } label: {
          Label("Tools", systemImage: "ellipsis.circle")
        }
      }
    }
    .navigationTitle(m.selected?.name ?? "SSH Key Manager")
    .frame(minWidth: 835, minHeight: 625)
    .disabled(m.busy && !m.message.hasPrefix("Checking"))
    .task { await m.reload() }
    .sheet(item: $m.sheet) { item in
      switch item {
      case .add, .edit, .replace: Editor(model: m, mode: item)
      case .migrate: MigrationWizard(model: m)
      default: Auxiliary(m: m, panel: item)
      }
    }
    .alert(
      "SSH Key Manager",
      isPresented: Binding(get: { !m.problem.isEmpty }, set: { _ in m.problem = "" })
    ) {
      Button("OK") { m.problem = "" }
    } message: {
      Text(m.problem)
    }
  }
}
@main struct ManagerApp: App {
  init() {
    umask(0o077)
    signal(SIGPIPE, SIG_IGN)
  }
  var body: some Scene {
    Window("SSH Key Manager", id: "main") { RootView() }.defaultSize(width: 1020, height: 730)
    Settings { KeySettings() }
  }
}
