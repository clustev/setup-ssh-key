import AppKit
import Darwin
import Foundation

// For local ssh-keygen / ssh-add only. fd 2 is a private, read-only pipe.
// No passphrases are placed in the command line, environment or filesystem.
if ProcessInfo.processInfo.environment["SKM_PIPE"] == "1" {
  var st = stat()
  guard fstat(2, &st) == 0, st.st_mode & S_IFMT == S_IFIFO else { exit(1) }
  var data = Data()
  var c: UInt8 = 0
  while data.count < 512 && Darwin.read(2, &c, 1) == 1 {
    if c == 10 {
      data.append(10)
      FileHandle.standardOutput.write(data)
      exit(0)
    }
    data.append(c)
  }
  exit(1)
}
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let alert = NSAlert()
alert.messageText = "OpenSSH"
alert.informativeText = CommandLine.arguments.dropFirst().first ?? "Authentication required"
let confirm =
  ProcessInfo.processInfo.environment["SSH_ASKPASS_PROMPT"] == "confirm"
  || alert.informativeText.contains("yes/no")
let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 350, height: 26))
if !confirm {
  alert.accessoryView = field
  alert.window.initialFirstResponder = field
}
alert.addButton(withTitle: confirm ? "Trust Host" : "Continue")
alert.addButton(withTitle: "Cancel").keyEquivalent = "\u{1b}"
app.activate(ignoringOtherApps: true)
guard alert.runModal() == .alertFirstButtonReturn else { exit(1) }
print(confirm ? "yes" : field.stringValue)
