// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

/** What the screens can ask for. The real implementation is the ViewModel; fake mode uses [NoActions]. */
interface Actions {
    fun pickPhotos()
    fun pickFiles()
    fun openLink(text: String)
    fun acceptLink()
    fun declineLink()
    fun retryPreview()
    fun cancel()
    fun approve(allow: Boolean)
    fun answerRelay(allow: Boolean)
    fun dismiss()
}

object NoActions : Actions {
    override fun pickPhotos() = Unit
    override fun pickFiles() = Unit
    override fun openLink(text: String) = Unit
    override fun acceptLink() = Unit
    override fun declineLink() = Unit
    override fun retryPreview() = Unit
    override fun cancel() = Unit
    override fun approve(allow: Boolean) = Unit
    override fun answerRelay(allow: Boolean) = Unit
    override fun dismiss() = Unit
}
