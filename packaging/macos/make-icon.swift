// SPDX-License-Identifier: MPL-2.0

import Cocoa

guard CommandLine.arguments.count == 2 else {
    fputs("Usage: make-icon.swift <output-png-path>\n", stderr)
    exit(1)
}

let outputPath = CommandLine.arguments[1]
let size = 1024
let rect = NSRect(x: 0, y: 0, width: size, height: size)

guard let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil,
    pixelsWide: size,
    pixelsHigh: size,
    bitsPerSample: 8,
    samplesPerPixel: 4,
    hasAlpha: true,
    isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0,
    bitsPerPixel: 0
) else {
    fputs("Failed to allocate bitmap image\n", stderr)
    exit(1)
}

NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

let inset: CGFloat = 96
let tileRect = rect.insetBy(dx: inset, dy: inset)
let cornerRadius: CGFloat = 190
let tilePath = NSBezierPath(roundedRect: tileRect, xRadius: cornerRadius, yRadius: cornerRadius)

let gradient = NSGradient(
    starting: NSColor(calibratedRed: 0.08, green: 0.42, blue: 0.46, alpha: 1.0),
    ending: NSColor(calibratedRed: 0.05, green: 0.20, blue: 0.28, alpha: 1.0)
)
gradient?.draw(in: tilePath, angle: -45)

NSColor(calibratedWhite: 1.0, alpha: 0.14).setStroke()
tilePath.lineWidth = 10
tilePath.stroke()

let center = NSPoint(x: CGFloat(size) / 2, y: CGFloat(size) / 2)
let radius: CGFloat = 240
let strokeColor = NSColor(calibratedRed: 0.94, green: 0.98, blue: 0.98, alpha: 1.0)
strokeColor.setStroke()
strokeColor.setFill()

func drawSyncArc(startAngle: CGFloat, endAngle: CGFloat) {
    let arc = NSBezierPath()
    arc.lineWidth = 64
    arc.lineCapStyle = .round
    arc.appendArc(withCenter: center, radius: radius, startAngle: startAngle, endAngle: endAngle, clockwise: false)
    arc.stroke()

    let rad = endAngle * .pi / 180.0
    let tip = NSPoint(x: center.x + radius * cos(rad), y: center.y + radius * sin(rad))
    let tangentAngle = rad + .pi / 2.0
    let arrowLength: CGFloat = 110
    let arrowSpread: CGFloat = 0.62

    let left = NSPoint(
        x: tip.x - arrowLength * cos(tangentAngle - arrowSpread),
        y: tip.y - arrowLength * sin(tangentAngle - arrowSpread)
    )
    let right = NSPoint(
        x: tip.x - arrowLength * cos(tangentAngle + arrowSpread),
        y: tip.y - arrowLength * sin(tangentAngle + arrowSpread)
    )
    let head = NSBezierPath()
    head.move(to: tip)
    head.line(to: left)
    head.line(to: right)
    head.close()
    head.fill()
}

drawSyncArc(startAngle: 25, endAngle: 165)
drawSyncArc(startAngle: 205, endAngle: 345)

NSGraphicsContext.restoreGraphicsState()

guard let png = rep.representation(using: .png, properties: [:]) else {
    fputs("Failed to encode PNG\n", stderr)
    exit(1)
}
try png.write(to: URL(fileURLWithPath: outputPath))
