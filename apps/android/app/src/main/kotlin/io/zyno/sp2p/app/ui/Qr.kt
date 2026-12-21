// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/** QR modules for [text], or null if it cannot be encoded (the link is still shown as text). */
fun qrMatrix(text: String): Array<BooleanArray>? = try {
    val m = QRCodeWriter().encode(
        text,
        BarcodeFormat.QR_CODE,
        0,
        0,
        mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 0),
    )
    Array(m.height) { y -> BooleanArray(m.width) { x -> m.get(x, y) } }
} catch (_: Exception) {
    null
}

/** Dark modules on a white quiet zone, in both themes: scans most reliably. */
@Composable
fun QrCode(text: String, modifier: Modifier = Modifier, size: Dp = 168.dp) {
    val matrix = remember(text) { qrMatrix(text) } ?: return
    Canvas(
        modifier
            .size(size)
            .clip(RoundedCornerShape(8.dp))
            .background(Color.White)
            .padding(10.dp)
            .semantics { contentDescription = "QR code for the share link" },
    ) {
        val n = matrix.size
        val cell = this.size.width / n
        for (y in 0 until n) {
            for (x in 0 until n) {
                if (matrix[y][x]) {
                    drawRect(
                        Color(0xFF15171C),
                        topLeft = Offset(x * cell, y * cell),
                        size = Size(cell + 0.5f, cell + 0.5f),
                    )
                }
            }
        }
    }
}
