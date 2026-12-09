// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import dev.sorane.send.android.PasskeyPortraitStore

internal fun portraitOperationMessage(
    error: Exception,
    operation: String,
    payload: String = "証明書データ",
): String = when (error) {
    is PasskeyPortraitStore.PromptCancelledException -> "${operation}操作をキャンセルしました。"
    is PasskeyPortraitStore.IncompleteMyNumberCardException -> "4桁の暗証番号で、顔写真と個人番号を含むカード情報を再度読み取ってください。"
    is PasskeyPortraitStore.PrfUnavailableException -> "PRF対応のPasskeyが必要です。"
    is PasskeyPortraitStore.ImportNotEligibleException ->
        "カード代替電磁的記録が利用できない端末・カードである確認、または個人番号提出オプトインが必要です。"
    else -> "${payload}の${operation}に失敗しました。Passkeyと端末設定を確認してください。"
}
