// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// What Apple's own link preview (LinkPresentation, the one in Messages) makes of each page.   apple BASE OUT PAGE…
// BASE is a server that gives out the site with its own address in place of polaris-id.org (see apple.cjs). For each page: title, size of the picture, and the finished bubble as OUT/PAGE.png.
import AppKit
import LinkPresentation
let args = CommandLine.arguments, base = args[1], out = args[2], pages = Array(args[3...])
let app = NSApplication.shared; app.setActivationPolicy(.prohibited)
var left = pages
func next() {
    guard let page = left.first else { exit(0) }
    left.removeFirst()
    let p = LPMetadataProvider(); p.timeout = 15
    p.startFetchingMetadata(for: URL(string: base + "/" + page)!) { m, e in
        guard let m = m else { print("!!", page, e?.localizedDescription ?? "nothing"); DispatchQueue.main.async { next() }; return }
        let done: (NSImage?) -> Void = { image in DispatchQueue.main.async {
            print(page, "|", m.title ?? "no title", "|", image.map { "picture \(Int($0.representations.first?.pixelsWide ?? 0))x\(Int($0.representations.first?.pixelsHigh ?? 0))" } ?? "NO PICTURE", "| icon", m.iconProvider != nil)
            let v = LPLinkView(metadata: m); v.appearance = NSAppearance(named: .darkAqua); let own = v.intrinsicContentSize; v.frame = NSRect(origin: .zero, size: own); let fit = v.fittingSize; print("   its own size", Int(own.width), "x", Int(own.height), "| fitting", Int(fit.width), "x", Int(fit.height))
            let w = NSWindow(contentRect: v.frame, styleMask: .borderless, backing: .buffered, defer: false); w.contentView = v; w.setFrameOrigin(NSPoint(x: -4000, y: -4000)); w.orderFrontRegardless()
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { if let r = v.bitmapImageRepForCachingDisplay(in: v.bounds) { v.cacheDisplay(in: v.bounds, to: r); try? r.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: out + "/" + page + ".png")) }; w.orderOut(nil); next() }
        } }
        if let i = m.imageProvider { _ = i.loadObject(ofClass: NSImage.self) { o, _ in done(o as? NSImage) } } else { done(nil) }
    }
}
DispatchQueue.main.async { next() }
app.run()
