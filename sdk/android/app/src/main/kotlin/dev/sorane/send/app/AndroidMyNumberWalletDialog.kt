// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.content.ActivityNotFoundException
import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import dev.sorane.send.android.CardSubstituteDeviceSupport

@Composable
internal fun AndroidMyNumberWalletDialog(
    activity: ComponentActivity,
    deviceSupport: CardSubstituteDeviceSupport,
    threads: List<ConversationThread>,
    onDismiss: () -> Unit,
    onOpenThread: (String) -> Unit,
) {
    val requests = remember(threads) { pendingMyNumberPresentationRequests(threads) }
    var walletUnavailable by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text("Android のマイナンバーカード") },
        text = {
            Column(
                modifier = Modifier.heightIn(max = 460.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (deviceSupport == CardSubstituteDeviceSupport.UNSUPPORTED) {
                    Text("この端末は属性証明機能の動作要件を満たしていません。")
                }
                Text("搭載したカードの内容は Google ウォレットで確認できます。")
                OutlinedButton(
                    onClick = {
                        try {
                            activity.startActivity(
                                Intent(Intent.ACTION_MAIN)
                                    .addCategory(Intent.CATEGORY_LAUNCHER)
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                    .setPackage("com.google.android.apps.walletnfcrel"),
                            )
                            walletUnavailable = false
                        } catch (_: ActivityNotFoundException) {
                            walletUnavailable = true
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Google ウォレットを開く") }
                if (walletUnavailable) {
                    Text("Google ウォレットを開けませんでした。", color = MaterialTheme.colorScheme.error)
                }

                Text("提示依頼", style = MaterialTheme.typography.titleSmall)
                if (requests.isEmpty()) {
                    Text("未回答のマイナンバーカード提示依頼はありません。", style = MaterialTheme.typography.bodySmall)
                } else {
                    Text("共有する内容は、提示時に Google ウォレットの同意画面で確認できます。", style = MaterialTheme.typography.bodySmall)
                    for (request in requests) {
                        OutlinedCard(
                            onClick = { onOpenThread(request.peer.peerId) },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(request.peer.displayName, style = MaterialTheme.typography.titleSmall)
                                val fields = request.claims.joinToString("、") { it.label }
                                Text(
                                    if (fields.isEmpty()) "要求された項目の指定なし" else "要求された項目　$fields",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                request.purpose?.let {
                                    Text("利用目的　$it", style = MaterialTheme.typography.bodySmall)
                                }
                                Text("トークを開く", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("閉じる") } },
    )
}
