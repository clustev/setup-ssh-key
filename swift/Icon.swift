import AppKit

for base in [16, 32, 128, 256, 512] {
  for scale in [1, 2] {
    let n = base * scale
    let img = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: n, pixelsHigh: n, bitsPerSample: 8, samplesPerPixel: 4,
      hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let context = NSGraphicsContext(bitmapImageRep: img)!
    NSGraphicsContext.current = context
    let g = context.cgContext
    g.scaleBy(x: CGFloat(n) / 1024, y: CGFloat(n) / 1024)
    let shape = NSBezierPath(
      roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 192, yRadius: 192)
    NSGradient(
      starting: NSColor(srgbRed: 0.03, green: 0.16, blue: 0.25, alpha: 1),
      ending: NSColor(srgbRed: 0.03, green: 0.58, blue: 0.6, alpha: 1))!.draw(in: shape, angle: 58)
    g.setLineCap(.round)
    g.setLineJoin(.round)
    g.setStrokeColor(NSColor.white.cgColor)
    g.setLineWidth(57)
    g.move(to: CGPoint(x: 269, y: 687))
    g.addLine(to: CGPoint(x: 385, y: 578))
    g.addLine(to: CGPoint(x: 269, y: 469))
    g.strokePath()
    g.setStrokeColor(NSColor(srgbRed: 0.56, green: 1, blue: 0.86, alpha: 1).cgColor)
    g.strokeEllipse(in: CGRect(x: 550, y: 483, width: 217, height: 217))
    g.move(to: CGPoint(x: 580, y: 512))
    g.addLine(to: CGPoint(x: 370, y: 302))
    g.strokePath()
    for (x, y) in [(380, 312), (451, 383)] {
      g.move(to: CGPoint(x: x, y: y))
      g.addLine(to: CGPoint(x: x + 55, y: y - 55))
      g.strokePath()
    }
    let suffix = scale == 1 ? "" : "@2x"
    try img.representation(using: .png, properties: [:])!.write(
      to: URL(fileURLWithPath: "build/AppIcon.iconset/icon_\(base)x\(base)\(suffix).png"))
  }
}

func be(_ n: Int) -> Data {
  var x = UInt32(n).bigEndian
  return withUnsafeBytes(of: &x) { Data($0) }
}
var chunks = Data()
for (code, file) in [
  ("icp4", "16x16"), ("ic11", "16x16@2x"), ("icp5", "32x32"), ("ic12", "32x32@2x"),
  ("ic07", "128x128"), ("ic13", "128x128@2x"), ("ic08", "256x256"), ("ic14", "256x256@2x"),
  ("ic09", "512x512"), ("ic10", "512x512@2x"),
] {
  let bytes = try Data(contentsOf: URL(fileURLWithPath: "build/AppIcon.iconset/icon_\(file).png"))
  chunks.append(Data(code.utf8) + be(8 + bytes.count) + bytes)
}
try (Data("icns".utf8) + be(chunks.count + 8) + chunks).write(
  to: URL(fileURLWithPath: "build/AppIcon.icns"))
