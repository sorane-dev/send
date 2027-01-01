// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.browser.customtabs.CustomTabsIntent
import dev.sorane.send.MikakiIntakeContract
import dev.sorane.send.MikakiIntakeErrorReason
import dev.sorane.send.MikakiIntakeException
import java.net.URI

/**
 * Opens verified Mikaki `link_only` approval URLs exclusively in the system browser
 * (Custom Tabs, falling back to `ACTION_VIEW` without ever using an embedded WebView).
 * Never logs approval URLs, transaction IDs, or server response details.
 */
internal object MikakiBrowserLauncher {
    private val txQueryRegex = Regex("^tx=[A-Za-z0-9_-]{43}$")

    fun validateApprovalUrl(approvalUrl: String): Boolean {
        if (approvalUrl.isEmpty() || approvalUrl.length > 512) return false
        if (approvalUrl.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7f }) return false
        val uri = try {
            URI(approvalUrl)
        } catch (_: Exception) {
            return false
        }
        val host = uri.host ?: return false
        val lower = host.lowercase()
        return uri.scheme == "https" &&
            uri.rawUserInfo == null &&
            uri.port == -1 &&
            uri.rawFragment == null &&
            host == lower &&
            lower.contains('.') &&
            lower != MikakiIntakeContract.MIKAKI_LINK_COMPLETION_HOST &&
            uri.rawPath == MikakiIntakeContract.MIKAKI_PASSPORT_APPROVE_PATH &&
            uri.rawQuery?.let { txQueryRegex.matches(it) } == true
    }

    fun openApprovalInSystemBrowser(activity: ComponentActivity, approvalUrl: String): Boolean {
        if (!validateApprovalUrl(approvalUrl)) return false
        val parsed = Uri.parse(approvalUrl)
        return try {
            CustomTabsIntent.Builder()
                .setShowTitle(true)
                .setShareState(CustomTabsIntent.SHARE_STATE_OFF)
                .build()
                .launchUrl(activity, parsed)
            true
        } catch (_: ActivityNotFoundException) {
            try {
                activity.startActivity(Intent(Intent.ACTION_VIEW, parsed))
                true
            } catch (_: ActivityNotFoundException) {
                false
            }
        }
    }

    fun describeIntakeError(error: MikakiIntakeException): String = when (error.reason) {
        MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN ->
            "Mikaki の URL が不正です（send.sorane.dev 以外の HTTPS オリジンを指定してください）。"
        MikakiIntakeErrorReason.INVALID_EVIDENCE ->
            "旅券データの形式を確認できませんでした。もう一度スキャンしてください。"
        MikakiIntakeErrorReason.PAYLOAD_TOO_LARGE ->
            "旅券データが上限サイズを超えています。"
        MikakiIntakeErrorReason.RATE_LIMITED ->
            "Mikaki への送信回数が上限に達しました。しばらく待ってからやり直してください。"
        MikakiIntakeErrorReason.VERIFICATION_FAILED ->
            "Mikaki で電子旅券の署名・有効性検証に失敗しました。"
        MikakiIntakeErrorReason.FEATURE_UNAVAILABLE ->
            "この Mikaki サーバーでは電子旅券連携が有効になっていません。"
        MikakiIntakeErrorReason.SERVICE_UNAVAILABLE ->
            "Mikaki の本人確認サービスが一時的に利用できません。"
        MikakiIntakeErrorReason.UNEXPECTED_STATUS ->
            "Mikaki から予期しない応答（${error.httpStatus ?: "?"}）が返りました。"
        MikakiIntakeErrorReason.INVALID_RESPONSE ->
            "Mikaki の応答を検証できなかったため連携を中断しました。"
        MikakiIntakeErrorReason.TRANSPORT ->
            "Mikaki への通信に失敗しました。ネットワークを確認してください。"
    }
}
