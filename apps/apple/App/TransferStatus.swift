// SPDX-License-Identifier: MIT

import SwiftUI

/// One line of the status list: a marker, a title and an optional detail.
struct StepRow: View {
    enum Status { case pending, active, done, failed }
    var state: Status
    var title: String
    var detail = ""

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            marker.frame(width: 20)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.body.weight(state == .active ? .semibold : .regular))
                    .foregroundStyle(color)
                if !detail.isEmpty {
                    Text(detail).font(.footnote).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(detail.isEmpty ? title : "\(title). \(detail)")
        .accessibilityValue(spoken)
    }

    @ViewBuilder private var marker: some View {
        switch state {
        case .pending: Image(systemName: "circle").foregroundStyle(.tertiary)
        case .active: Image(systemName: "circle.fill").foregroundStyle(.tint).symbolEffect(.pulse, options: .repeating)
        case .done: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
        case .failed: Image(systemName: "xmark.circle.fill").foregroundStyle(.red)
        }
    }

    private var color: Color {
        switch state {
        case .pending, .done: return .secondary
        case .active: return .primary
        case .failed: return .red
        }
    }

    private var spoken: String {
        switch state {
        case .pending: return "Not started"
        case .active: return "In progress"
        case .done: return "Done"
        case .failed: return "Failed"
        }
    }
}

/// Every stage of the transfer, as on the web page, with the verification code
/// under the key exchange that produced it.
struct StepList: View {
    var transfer: TransferState

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            ForEach(TransferState.Step.allCases, id: \.self) { step in
                let state = StepText.state(step, transfer)
                StepRow(
                    state: state, title: StepText.title(step, transfer, state: state),
                    detail: StepText.detail(step, transfer, state: state))
                if step == .keys, !transfer.verifyCode.isEmpty, transfer.status != .failed {
                    VerifyBlock(code: transfer.verifyCode)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                        .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
                        .padding(.leading, 30)
                }
            }
        }
    }
}

/// The status list's wording, separate from its layout so it can be tested.
enum StepText {
    static func state(_ step: TransferState.Step, _ t: TransferState) -> StepRow.Status {
        if step < t.step { return .done }
        if step > t.step { return .pending }
        return t.status == .failed ? .failed : .active
    }

    static func title(_ step: TransferState.Step, _ t: TransferState, state: StepRow.Status) -> String {
        let send = t.kind == .send
        let done = state == .done
        switch step {
        case .server:
            return done ? "Connected to the server" : "Connecting to the server"
        case .peer:
            if send { return done ? "Receiver joined" : "Waiting for the receiver" }
            return done ? "Joined the sender" : "Joining the sender"
        case .keys:
            return done ? "Encryption keys exchanged" : "Exchanging encryption keys"
        case .route:
            guard done else { return "Establishing a connection" }
            return t.relayed ? "Connected through a relay" : "Connected directly"
        case .data:
            if t.isFinishing { return send ? "Waiting for the receiver to verify" : "Verifying and saving" }
            return send ? "Sending" : "Receiving"
        }
    }

    static func detail(_ step: TransferState.Step, _ t: TransferState, state: StepRow.Status) -> String {
        switch step {
        case .server:
            return ""
        case .peer:
            if state == .done { return peer(t.peerType) }
            guard state == .active, t.kind == .receive else { return "" }
            switch t.signaling {
            case "sender-reconnecting": return "The sender is reconnecting."
            case "waiting-for-sender": return "Waiting for the sender to come back online."
            default: return ""
            }
        case .keys:
            return ""
        case .route:
            switch state {
            case .done: return method(t.method)
            case .active, .failed: return attempts(t.attempts)
            case .pending: return ""
            }
        case .data:
            return ""
        }
    }

    static func peer(_ type: String) -> String {
        switch type {
        case "browser": return "Using a web browser"
        case "cli": return "Using an SP2P app or the command line"
        default: return ""
        }
    }

    static func method(_ m: String) -> String {
        switch m {
        case "tcp": return "TCP"
        case "webrtc": return "WebRTC"
        default: return ""
        }
    }

    /// "Trying TCP and WebRTC" or "TCP failed · Trying WebRTC".
    static func attempts(_ a: [String: String]) -> String {
        let methods = ["tcp", "webrtc"]
        let failed = methods.filter { a[$0] == "failed" }.map { "\(method($0)) failed" }
        let trying = methods.filter { a[$0] == "trying" }.map(method)
        let connected = methods.filter { a[$0] == "connected" }.map { "\(method($0)) connected" }
        return (failed + (trying.isEmpty ? [] : ["Trying " + trying.joined(separator: " and ")]) + connected)
            .joined(separator: " · ")
    }
}

/// Percent, time left, bar, bytes and speed.
struct TransferProgress: View {
    var transfer: TransferState

    var body: some View {
        let total = transfer.total
        VStack(alignment: .leading, spacing: 8) {
            if total > 0 {
                HStack(alignment: .firstTextBaseline) {
                    Text("\(Format.percent(transfer.done, total))%").font(.title2.weight(.semibold).monospacedDigit())
                    Spacer(minLength: 8)
                    if let s = transfer.secondsLeft {
                        Text("\(Format.duration(ms: Int64(s) * 1000)) left")
                            .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
                ProgressView(value: Double(min(transfer.done, total)), total: Double(total))
                    .scaleEffect(x: 1, y: 2)
                    .padding(.vertical, 2)
            } else {
                ProgressView().frame(maxWidth: .infinity)
            }
            HStack {
                Text(total > 0
                     ? "\(Format.size(transfer.done)) of \(Format.size(total))"
                     : Format.size(transfer.done))
                Spacer(minLength: 8)
                if let v = transfer.rate.bytesPerSecond, !transfer.isFinishing { Text(Format.speed(v)) }
            }
            .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

/// What a finished transfer moved, how fast and over which connection.
struct TransferSummary: View {
    var transfer: TransferState

    private var rows: [(String, String)] {
        var r: [(String, String)] = []
        let size = transfer.done > 0 ? transfer.done : transfer.size
        let what = Format.describe(size: size, isFolder: transfer.isFolder, fileCount: transfer.fileCount)
        if !what.isEmpty { r.append(("Size", what)) }
        if transfer.durationMs > 0 { r.append(("Time", Format.duration(ms: transfer.durationMs))) }
        if let v = transfer.averageSpeed { r.append(("Average speed", Format.speed(v))) }
        let method = StepText.method(transfer.method)
        if !method.isEmpty { r.append(("Connection", "\(transfer.relayed ? "Relayed" : "Direct") · \(method)")) }
        return r
    }

    var body: some View {
        if !rows.isEmpty {
            VStack(spacing: 8) {
                ForEach(rows, id: \.0) { label, value in
                    HStack(alignment: .firstTextBaseline) {
                        Text(label).foregroundStyle(.secondary)
                        Spacer(minLength: 12)
                        Text(value).monospacedDigit().multilineTextAlignment(.trailing)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
            .font(.subheadline)
            .padding(12)
            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
        }
    }
}
