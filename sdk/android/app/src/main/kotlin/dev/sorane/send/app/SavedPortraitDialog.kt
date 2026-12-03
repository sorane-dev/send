// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.activity.ComponentActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.withResumed
import dev.sorane.send.android.PasskeyPortraitStore
import dev.sorane.send.android.PhysicalCardKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
internal fun SavedPortraitDialog(activity: ComponentActivity, store: PasskeyPortraitStore, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var cards by remember { mutableStateOf<PasskeyPortraitStore.SavedCards?>(null) }
    var busy by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    var deletion by remember { mutableStateOf<PhysicalCardKind?>(null) }

    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE) {
                cards = null
                deletion = null
            }
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer) }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text("保存したIC書類データ") },
        text = {
            Column(
                Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val photos = cards?.portraits
                when {
                    busy -> Text("パスキーを確認しています。")
                    photos == null && notice == null -> Text("パスキーで保存データを復号します。")
                    photos?.isEmpty() == true && cards?.passport == null -> Text("保存したIC書類データはありません。")
                }
                photos?.forEach { (kind, bitmap) ->
                    Text(kind.displayName(), style = MaterialTheme.typography.titleMedium)
                    Image(
                        bitmap = bitmap.asImageBitmap(),
                        contentDescription = "暗号化して保存した顔写真",
                        modifier = Modifier.fillMaxWidth().heightIn(max = 160.dp),
                    )
                    TextButton(onClick = { deletion = kind }) { Text("この写真を削除") }
                }
                cards?.passport?.let { passport ->
                    CardAttributes(passport, includePortrait = false)
                    TextButton(onClick = { deletion = PhysicalCardKind.PASSPORT }) { Text("旅券データを削除") }
                }
                notice?.let { Text(it) }
            }
        },
        confirmButton = {
            if (cards == null) {
                Button(
                    enabled = !busy,
                    onClick = {
                        busy = true
                        notice = null
                        scope.launch {
                            try {
                                val unlocked = store.loadCards(activity)
                                activity.lifecycle.withResumed { cards = unlocked }
                            } catch (error: CancellationException) {
                                throw error
                            } catch (error: Exception) {
                                notice = portraitOperationMessage(error, "表示")
                            } finally {
                                busy = false
                            }
                        }
                    },
                ) { Text("パスキーで開く") }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("閉じる") } },
    )

    deletion?.let { kind ->
        val payload = if (kind == PhysicalCardKind.PASSPORT) "旅券データ" else "顔写真"
        AlertDialog(
            onDismissRequest = { deletion = null },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("保存した${payload}を削除") },
            text = { Text("${kind.displayName()}の保存済みの${payload}を削除します。") },
            confirmButton = {
                TextButton(onClick = {
                    deletion = null
                    cards = null
                    busy = true
                    notice = null
                    scope.launch {
                        try {
                            store.delete(activity, kind)
                            notice = "${payload}を削除しました。"
                        } catch (error: CancellationException) {
                            throw error
                        } catch (error: Exception) {
                            notice = portraitOperationMessage(error, "削除", payload)
                        } finally {
                            busy = false
                        }
                    }
                }) { Text("削除") }
            },
            dismissButton = { TextButton(onClick = { deletion = null }) { Text("キャンセル") } },
        )
    }
}

internal fun portraitOperationMessage(error: Exception, operation: String, payload: String = "IC書類データ"): String = when (error) {
    is PasskeyPortraitStore.PromptCancelledException -> "${operation}をキャンセルしました。"
    is PasskeyPortraitStore.PrfUnavailableException -> "PRFに対応したパスキーが必要です。"
    else -> "${payload}を${operation}できませんでした。パスキーとアプリの設定を確認してください。"
}
