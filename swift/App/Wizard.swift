import SwiftUI

struct MigrationWizard: View {
  @ObservedObject var model: Manager
  @Environment(\.dismiss) var dismiss
  @LocalState private var selected = Set<String>()
  @LocalState private var step = 0
  @LocalState private var options = Deployment(plan: KeyPlan(prefs: .current))
  @LocalState private var repeated = ""
  @LocalState private var phase = ""
  @LocalState private var completed = 0
  @LocalState private var results = [String: String]()
  @LocalState private var migrated = [Change]()
  @LocalState private var confirmRemoval = false
  @LocalState private var stop = false
  @LocalState private var errorText = ""
  @LocalState private var removing = false
  var chosen: [Profile] { model.profiles.filter { selected.contains($0.id) } }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Label("Dedicated Keys", systemImage: "key.fill").font(.title2.bold())
        Spacer()
        Text("Step \(step+1) of 4").foregroundStyle(.secondary)
      }
      HStack {
        ForEach(["Select", "Preview", "Migrate", "Report"].indices, id: \.self) { i in
          VStack(alignment: .leading) {
            Capsule().fill(i <= step ? Color.accentColor : Color.secondary.opacity(0.18)).frame(
              height: 4)
            Text(["Select", "Preview", "Migrate", "Report"][i]).font(.caption)
          }
        }
      }
      switch step {
      case 0:
        HStack {
          Text("\(selected.count) selected")
          Spacer()
          Button("Select All") { selected = Set(model.profiles.map { $0.id }) }
          Button("Clear") { selected = [] }
        }
        List(model.profiles, id: \.id) { p in
          Toggle(
            isOn: Binding(
              get: { selected.contains(p.id) },
              set: { value in if value { selected.insert(p.id) } else { selected.remove(p.id) } })
          ) {
            HStack {
              Text(p.label)
              Spacer()
              Text(model.identities[p.id]?.usage ?? "Unknown").foregroundStyle(.secondary)
            }
          }.toggleStyle(.checkbox)
        }
      case 1:
        Text(
          "Create \(chosen.count) Ed25519 key pairs in ~/.ssh/keys/. Each login is tested before and after the profile update. Previous keys stay in place."
        )
        Form {
          Section("New keys") { KeyOptions(plan: $options.plan, repeatText: $repeated) }
          DisclosureGroup("Advanced") {
            AdvancedOptions(prefs: $options.plan.prefs)
            Toggle("Use password login", isOn: $options.password)
            Toggle("Use shared Windows administrator file", isOn: $options.shared)
            if options.shared { Text("Other administrators using this file may gain access.") }
          }
          Section("Profiles") { ForEach(chosen, id: \.id) { p in Text(p.id) } }
        }.formStyle(.grouped)
      case 2:
        Spacer()
        Text(phase).font(.headline)
        ProgressView(
          value: Double(completed),
          total: Double(max(1, removing ? migrated.filter { $0.removable }.count : chosen.count)))
        Text("\(completed) completed").foregroundStyle(.secondary)
        Spacer()
      default:
        Text("\(migrated.count) of \(selected.count) profiles migrated").font(.headline)
        List(chosen, id: \.id) { p in
          VStack(alignment: .leading) {
            Text(p.id).bold()
            Text(results[p.id] ?? "Skipped").foregroundStyle(.secondary).textSelection(.enabled)
          }
        }
        if migrated.contains(where: { $0.removable }) && !removing {
          Button("Remove previous public key from migrated servers…", role: .destructive) {
            confirmRemoval = true
          }
        }
        Text(
          "Windows and unverified previous keys require manual removal. No local private keys are deleted."
        ).font(.caption).foregroundStyle(.secondary)
      }
      if !errorText.isEmpty { Text(errorText).foregroundStyle(.orange) }
      Divider()
      HStack {
        if step == 1 { Button("Back") { step = 0 } }
        Spacer()
        if step == 2 {
          Button(stop ? "Stopping…" : "Stop After Current Server") { stop = true }.disabled(stop)
        } else {
          Button(step == 3 ? "Done" : "Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
          if step < 2 {
            Button(step == 0 ? "Preview" : "Start Migration") {
              if step == 0 { step = 1 } else { start() }
            }.disabled(selected.isEmpty).keyboardShortcut(.defaultAction)
          }
        }
      }
    }.padding(24).frame(width: 580, height: 555).interactiveDismissDisabled(step == 2)
      .onAppear { selected = model.migrationSelection }
      .confirmationDialog(
        "Remove old public keys from \(migrated.filter{$0.removable}.count) verified Unix accounts? Other clients using these keys may lose access.",
        isPresented: $confirmRemoval, titleVisibility: .visible
      ) {
        Button("Remove Previous Public Keys", role: .destructive) { remove() }
        Button("Cancel", role: .cancel) {}
      }
  }
  func start() {
    do {
      let config = try validated(options, repeated)
      let targets = chosen
      step = 2
      errorText = ""
      stop = false
      Task {
        for p in targets {
          if stop { break }
          phase = "Checking \(p.name)"
          do {
            let change = try await Task.detached {
              try liveMigration.deploy(p, old: p, options: config) { stage in
                DispatchQueue.main.async { phase = p.name + " · " + stage }
              }
            }.value
            phase = "Testing automation access • " + p.name
            let report = await Task.detached { liveProbe.test(change.profile) }.value
            model.record(change.profile, report)
            migrated.append(change)
            results[p.id] = "Verified • \(report.status.rawValue) • Previous access retained"
          } catch { results[p.id] = String(describing: error) }
          completed += 1
        }
        await model.reload()
        step = 3
      }
    } catch { errorText = String(describing: error) }
  }
  func remove() {
    step = 2
    completed = 0
    stop = false
    removing = true
    Task {
      for change in migrated where change.removable {
        if stop { break }
        phase = "Removing previous key · " + change.profile.name
        do {
          try await Task.detached { try liveMigration.revoke(change) }.value
          results[change.profile.id] = "Previous public key removed. New login verified."
        } catch { results[change.profile.id] = String(describing: error) }
        completed += 1
      }
      await model.reload()
      step = 3
    }
  }
}
