// SPDX-License-Identifier: MIT

import CoreImage.CIFilterBuiltins
import SwiftUI
import UniformTypeIdentifiers

/// Card chrome: kicker, title and subtitle above arbitrary content.
struct Card<Content: View>: View {
    var kicker: String?
    var title: String?
    var subtitle: String?
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if kicker != nil || title != nil {
                VStack(alignment: .leading, spacing: 4) {
                    if let kicker {
                        Text(kicker).font(.footnote.weight(.semibold)).foregroundStyle(.secondary).textCase(.uppercase)
                    }
                    if let title {
                        Text(title).font(.title2.weight(.semibold)).lineLimit(3).textSelection(.enabled)
                    }
                    if let subtitle, !subtitle.isEmpty {
                        Text(subtitle).font(.subheadline).foregroundStyle(.secondary)
                    }
                }
            }
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }
}

struct Banner: View {
    var text: String
    var body: some View {
        Text(text)
            .font(.subheadline)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(Color.orange.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
            .accessibilityAddTraits(.isStaticText)
    }
}

struct NoticeBanner: View {
    var text: String
    var dismiss: () -> Void
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(text).font(.subheadline)
            Spacer(minLength: 8)
            Button("Dismiss", action: dismiss).font(.subheadline)
        }
        .padding(12)
        .background(Color.red.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
    }
}

/// The failure message, with the technical cause collapsed under "Details".
struct ErrorBlock: View {
    var error: ErrorInfo
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(error.message).font(.body).foregroundStyle(.red)
            if !error.detail.isEmpty {
                DisclosureGroup("Details", isExpanded: $expanded) {
                    Text(error.detail)
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .padding(.top, 4)
                }
                .font(.subheadline)
            }
        }
        .accessibilityElement(children: .contain)
    }
}

struct VerifyBlock: View {
    var code: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Verification code").font(.footnote).foregroundStyle(.secondary)
            Text(code).font(.system(.title3, design: .monospaced).weight(.semibold)).textSelection(.enabled)
            Text("Check that this code matches on the other side.").font(.footnote).foregroundStyle(.secondary)
        }
    }
}

struct QRView: View {
    var text: String

    var body: some View {
        if let image = Self.render(text) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .padding(12)
                .background(Color.white, in: RoundedRectangle(cornerRadius: 12))  // always dark-on-white
                .accessibilityLabel("QR code for the share link")
        }
    }

    static func render(_ text: String) -> UIImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        f.correctionLevel = "M"
        guard let out = f.outputImage else { return nil }
        let scaled = out.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/// Full-width card button: filled accent when prominent, tinted otherwise.
struct FillButtonStyle: ButtonStyle {
    static let minHeight: CGFloat = 54
    static let cornerRadius: CGFloat = 14
    var prominent = false
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        let destructive = configuration.role == .destructive
        configuration.label
            .font(.body.weight(.semibold))
            .padding(.vertical, 8)
            // One height for every button, whatever its icon.
            .frame(maxWidth: .infinity, minHeight: Self.minHeight)
            .foregroundStyle(prominent ? Color.white : (destructive ? Color.red : Color.accentColor))
            .background(
                prominent ? Color.accentColor : Color(.tertiarySystemFill),
                in: RoundedRectangle(cornerRadius: Self.cornerRadius)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.7 : 1) : 0.4)
    }
}

/// A column of full-width buttons, primary first.
struct ActionRow<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(spacing: 10) { content }
            .buttonStyle(FillButtonStyle())
    }
}

extension View {
    func primaryAction() -> some View {
        self.buttonStyle(FillButtonStyle(prominent: true))
    }
}

/// The system paste control, sized like the other buttons. SwiftUI's
/// `PasteButton` keeps its own size, and a plain button reading the pasteboard
/// would make iOS ask for permission on every paste.
struct PasteControl: UIViewRepresentable {
    var onPaste: (String) -> Void

    func makeCoordinator() -> Target { Target() }

    func makeUIView(context: Context) -> UIPasteControl {
        let config = UIPasteControl.Configuration()
        config.displayMode = .iconAndLabel
        config.cornerStyle = .fixed
        config.cornerRadius = FillButtonStyle.cornerRadius
        // The other buttons' gray, as an opaque color: the system ignores taps
        // on a paste control whose label might not be legible.
        config.baseBackgroundColor = UIColor {
            $0.userInterfaceStyle == .dark
                ? UIColor(red: 0.19, green: 0.19, blue: 0.20, alpha: 1)
                : UIColor(red: 0.93, green: 0.93, blue: 0.94, alpha: 1)
        }
        config.baseForegroundColor = .tintColor
        let control = UIPasteControl(configuration: config)
        control.target = context.coordinator
        return control
    }

    func updateUIView(_ view: UIPasteControl, context: Context) {
        context.coordinator.onPaste = onPaste
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UIPasteControl, context: Context) -> CGSize? {
        CGSize(
            width: proposal.width ?? uiView.intrinsicContentSize.width,
            height: max(proposal.height ?? 0, FillButtonStyle.minHeight))
    }

    final class Target: UIResponder {
        var onPaste: ((String) -> Void)?

        override init() {
            super.init()
            pasteConfiguration = UIPasteConfiguration(
                acceptableTypeIdentifiers: [UTType.url.identifier, UTType.plainText.identifier])
        }

        override func canPaste(_ itemProviders: [NSItemProvider]) -> Bool {
            itemProviders.contains { $0.canLoadObject(ofClass: NSString.self) || $0.canLoadObject(ofClass: NSURL.self) }
        }

        override func paste(itemProviders: [NSItemProvider]) {
            let deliver: @Sendable (String?) -> Void = { [weak self] s in
                guard let s else { return }
                DispatchQueue.main.async { self?.onPaste?(s) }
            }
            if let p = itemProviders.first(where: { $0.canLoadObject(ofClass: NSString.self) }) {
                _ = p.loadObject(ofClass: NSString.self) { o, _ in deliver(o as? String) }
            } else if let p = itemProviders.first(where: { $0.canLoadObject(ofClass: NSURL.self) }) {
                _ = p.loadObject(ofClass: NSURL.self) { o, _ in deliver((o as? URL)?.absoluteString) }
            }
        }
    }
}
