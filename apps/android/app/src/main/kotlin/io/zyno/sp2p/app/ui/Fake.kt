// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import io.zyno.sp2p.app.state.ApprovalUi
import io.zyno.sp2p.app.state.AppInfo
import io.zyno.sp2p.app.state.ExportUi
import io.zyno.sp2p.app.state.Kind
import io.zyno.sp2p.app.state.LinkStatus
import io.zyno.sp2p.app.state.LinkUi
import io.zyno.sp2p.app.state.RearmUi
import io.zyno.sp2p.app.state.SAVE_TO_APP
import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.state.TransferUi
import io.zyno.sp2p.app.state.UiState
import java.time.ZoneOffset
import java.util.Locale

private const val MIB = 1024L * 1024
private const val GIB = 1024L * MIB

/**
 * Deterministic UI states for screenshots (and previews). Fixed clock, fixed
 * data, the same composables as the real app. The names match the files the
 * screenshot tests write.
 */
enum class FakeState(val id: String, val state: UiState) {
    Home("01-home", UiState.Home()),

    SendWaiting(
        "02-send-waiting",
        UiState.Transfer(
            TransferUi(
                kind = Kind.Send, status = Status.Waiting, name = "design-assets", size = 412 * MIB,
                isFolder = true, fileCount = 24, shareUrl = FakeData.SHARE_URL,
                expiresMs = FakeData.NOW_MS + 24 * 60 * 60_000 - 60_000,
                rearm = RearmUi(1, 3),
            ),
        ),
    ),

    SendVerify(
        "03-send-verify",
        UiState.Transfer(
            TransferUi(
                kind = Kind.Send, status = Status.Connecting, name = "design-assets", size = 412 * MIB,
                isFolder = true, fileCount = 24, peerType = "browser", verifyCode = "a3f81c07",
            ),
        ),
    ),

    ReceivePreview(
        "04-receive-preview",
        UiState.Link(
            LinkUi(
                status = LinkStatus.Ready, host = "sp2p.io", name = "invoice-2026-11.pdf",
                size = (2.4 * MIB).toLong(), fileCount = 1,
            ),
        ),
    ),

    ReceiveNonDefaultHost(
        "05-receive-nondefault-host",
        UiState.Link(
            LinkUi(
                status = LinkStatus.Ready, host = "files.example.net", defaultServer = false, postQuantum = false,
                name = "design-assets", size = 412 * MIB, isFolder = true, fileCount = 24,
                saveTo = SAVE_TO_APP,
            ),
        ),
    ),

    RelayPrompt(
        "06-relay-prompt",
        UiState.Transfer(
            TransferUi(
                kind = Kind.Receive, status = Status.Relay, name = "design-assets", size = 1536 * MIB,
                isFolder = true, fileCount = 48,
            ),
        ),
    ),

    ReceiveProgress(
        "07-receive-progress",
        UiState.Transfer(
            TransferUi(
                kind = Kind.Receive, status = Status.Transferring, name = "design-assets", size = 1536 * MIB,
                isFolder = true, fileCount = 48, peerType = "app", verifyCode = "5be20d94", method = "tcp",
                done = 640 * MIB, total = 1536 * MIB,
            ),
        ),
    ),

    ReceiveDone(
        "08-receive-done",
        UiState.Transfer(
            TransferUi(
                kind = Kind.Receive, status = Status.Done, name = "design-assets", size = 1536 * MIB,
                isFolder = true, fileCount = 48, done = 1536 * MIB, total = 1536 * MIB, durationMs = 52_000,
                savedPath = "Android/data/io.zyno.sp2p/files/Received/design-assets",
            ),
        ),
    ),

    ReceiveDoneDownloads(
        "11-receive-done-downloads",
        UiState.Transfer(
            TransferUi(
                kind = Kind.Receive, status = Status.Done, name = "invoice-2026-11.pdf", size = (2.4 * MIB).toLong(),
                fileCount = 1, done = (2.4 * MIB).toLong(), total = (2.4 * MIB).toLong(), durationMs = 3_000,
                savedUri = "content://media/external/downloads/1042", savedWhere = "Downloads › invoice-2026-11.pdf",
                savedMime = "application/pdf",
            ),
        ),
    ),

    ReceiveDoneFolderExport(
        "12-receive-done-folder-export",
        UiState.Transfer(
            TransferUi(
                kind = Kind.Receive, status = Status.Done, name = "design-assets", size = 412 * MIB,
                isFolder = true, fileCount = 24, done = 412 * MIB, total = 412 * MIB, durationMs = 19_000,
                savedPath = "Android/data/io.zyno.sp2p/files/Received/design-assets",
            ),
        ),
    ),

    ErrorWrongCode(
        "09-error-wrong-code",
        UiState.Link(
            LinkUi(
                status = LinkStatus.Invalid, host = "sp2p.io",
                errorMessage = "The code doesn't match. Check the link.",
                errorDetail = "preview rejected by the sender",
            ),
        ),
    ),

    ErrorExpired(
        "10-error-expired",
        UiState.Link(
            LinkUi(
                status = LinkStatus.Invalid, host = "sp2p.io",
                errorMessage = "This link has expired or was closed.",
                errorDetail = "session not found",
            ),
        ),
    ),
    ;

    companion object {
        /** The folder export mid-copy, not in the screenshot set but handy for previews. */
        val exporting = UiState.Transfer(
            (ReceiveDoneFolderExport.state as UiState.Transfer).transfer.copy(export = ExportUi.Copying(180 * MIB, 412 * MIB)),
        )

        /** An approval prompt, not in the screenshot set but handy for previews. */
        val approval = UiState.Transfer(
            TransferUi(
                kind = Kind.Receive, status = Status.Approval, name = "backup.tar.gz", verifyCode = "5be20d94",
                approval = ApprovalUi("backup.tar.gz", (3.1 * GIB).toLong(), false, 1),
            ),
        )
    }
}

object FakeData {
    /** 2026-12-16T12:00:00Z */
    const val NOW_MS = 1_797_422_400_000L
    const val SHARE_URL = "https://sp2p.io/r#k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A"
    val info = AppInfo(version = "0.1.0", server = "sp2p.io")
    val clock = Clock({ NOW_MS }, ZoneOffset.UTC, Locale.US)
}
