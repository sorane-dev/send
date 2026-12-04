// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MarkChatUnread
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.sorane.send.TofuEntry
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private enum class ChatListFilter(val label: String) {
    ALL("すべて"),
    UNREAD("未読"),
    REQUESTS("提示リクエスト"),
}

@Composable
fun ChatsTab(
    threads: List<ConversationThread>,
    tofuEntries: List<TofuEntry>,
    showSearchBar: Boolean,
    onRefresh: () -> Unit,
    onOpenThread: (String) -> Unit,
    onCreateThread: (String, String?) -> Unit,
    openNewChatDialog: Boolean,
    onDismissNewChatDialog: () -> Unit,
) {
    var filter by rememberSaveable { mutableStateOf(ChatListFilter.ALL) }
    var searchQuery by rememberSaveable { mutableStateOf("") }

    val filtered = threads.filter { thread ->
        val matchesFilter = when (filter) {
            ChatListFilter.ALL -> true
            ChatListFilter.UNREAD -> thread.unreadCount > 0
            ChatListFilter.REQUESTS -> thread.hasPendingCredentialRequest
        }
        val q = searchQuery.trim().lowercase()
        val matchesQuery = q.isEmpty() ||
            thread.peer.displayName.lowercase().contains(q) ||
            (thread.peer.alias?.lowercase()?.contains(q) == true)
        matchesFilter && matchesQuery
    }

    Column(modifier = Modifier.fillMaxSize()) {
        if (showSearchBar) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("相手名・エイリアスで検索...") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            )
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ChatListFilter.entries.forEach { option ->
                FilterChip(
                    selected = filter == option,
                    onClick = { filter = option },
                    label = { Text(option.label) },
                )
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        if (filtered.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(32.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Icon(
                    imageVector = Icons.Default.MarkChatUnread,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary.copy(alpha = 0.7f),
                    modifier = Modifier.size(48.dp),
                )
                Spacer(Modifier.height(12.dp))
                Text(
                    text = if (threads.isEmpty()) "まだトークがありません" else "一致するトークはありません",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "右下の「新規トーク」から相手を追加するか、受信箱を更新してメッセージを確認してください。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(16.dp))
                OutlinedButton(onClick = onRefresh) {
                    Icon(Icons.Default.Refresh, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("受信箱を確認")
                }
            }
        } else {
            LazyColumn(modifier = Modifier.fillMaxSize()) {
                items(filtered, key = { it.peer.peerId }) { thread ->
                    ThreadListRow(thread = thread, onClick = { onOpenThread(thread.peer.peerId) })
                    HorizontalDivider(
                        modifier = Modifier.padding(start = 74.dp),
                        color = MaterialTheme.colorScheme.outlineVariant,
                    )
                }
            }
        }
    }

    if (openNewChatDialog) {
        NewThreadDialog(
            tofuEntries = tofuEntries,
            onDismiss = onDismissNewChatDialog,
            onStart = { target, label ->
                onDismissNewChatDialog()
                onCreateThread(target, label)
            },
        )
    }
}

@Composable
private fun ThreadListRow(thread: ConversationThread, onClick: () -> Unit) {
    val last = thread.lastMessage
    val preview = when {
        last == null -> "トークを開始しました"
        last.kind == "oid4vp.request" && !last.fulfilled -> "証明書提示リクエストが届いています"
        last.kind == "oid4vp.request" && last.fulfilled -> "証明書を提示しました"
        last.kind == "oid4vp.response" -> "証明書レスポンス（検証可能）"
        last.kind == CredentialPayloadCodec.KIND_SELECTIVE_DISCLOSURE ->
            "選択的開示（${last.disclosedClaims.keys.joinToString("・") { CredentialPayloadCodec.friendlyClaimLabel(it) }}）"
        last.kind == "blob" || last.kind == "inline" -> "添付ファイル: ${last.filename ?: "attachment"}"
        else -> last.text.orEmpty()
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.Top,
    ) {
        PeerAvatar(name = thread.peer.displayName, trustLevel = thread.peer.trustLevel)

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Text(
                        text = thread.peer.displayName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    TrustBadgeIcon(thread.peer.trustLevel)
                }
                if (thread.lastTimestampMs > 0L) {
                    Text(
                        text = formatShortTime(thread.lastTimestampMs),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = preview,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (thread.unreadCount > 0) {
                    Spacer(Modifier.width(8.dp))
                    Surface(
                        shape = CircleShape,
                        color = MaterialTheme.colorScheme.primary,
                    ) {
                        Text(
                            text = thread.unreadCount.toString(),
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                            color = MaterialTheme.colorScheme.onPrimary,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }

            if (thread.hasPendingCredentialRequest) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = SoraneWarningAmber.copy(alpha = 0.14f),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Badge,
                            contentDescription = null,
                            tint = SoraneWarningAmber,
                            modifier = Modifier.size(13.dp),
                        )
                        Text(
                            text = "証明書提示リクエスト待機中",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = SoraneWarningAmber,
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun PeerAvatar(name: String, trustLevel: String, sizeDp: Int = 44) {
    val bg = when (trustLevel) {
        "verified" -> SoraneBrandBlue
        "self" -> Color(0xFF475569)
        else -> Color(0xFF0F766E)
    }
    val initial = name.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "?"
    Box(
        modifier = Modifier
            .size(sizeDp.dp)
            .clip(CircleShape)
            .background(bg),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = initial,
            color = Color.White,
            fontWeight = FontWeight.Bold,
            fontSize = (sizeDp * 0.38f).sp,
        )
    }
}

@Composable
internal fun TrustBadgeIcon(trustLevel: String) {
    when (trustLevel) {
        "verified" -> Icon(
            imageVector = Icons.Default.Verified,
            contentDescription = "検証済み",
            tint = SoraneVerifiedGreen,
            modifier = Modifier.size(15.dp),
        )
        "tofu", "self" -> Icon(
            imageVector = Icons.Default.Lock,
            contentDescription = "TOFU暗号化保護",
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(14.dp),
        )
    }
}

@Composable
private fun NewThreadDialog(
    tofuEntries: List<TofuEntry>,
    onDismiss: () -> Unit,
    onStart: (String, String?) -> Unit,
) {
    var target by rememberSaveable { mutableStateOf("") }
    var displayName by rememberSaveable { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("新しいトークを開始") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "相手のエイリアス（@alice）、ドメイン（web:example.jp）、または 'self' を入力してください。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = target,
                    onValueChange = { target = it },
                    label = { Text("宛先（@エイリアス / web:ドメイン / 共有ID / self）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = displayName,
                    onValueChange = { displayName = it },
                    label = { Text("表示名（任意）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    AssistChip(
                        onClick = {
                            target = "self"
                            if (displayName.isBlank()) displayName = "自分へのメモ"
                        },
                        label = { Text("自分へ送信 (Self)") },
                    )
                    tofuEntries.forEach { entry ->
                        AssistChip(
                            onClick = {
                                target = entry.alias
                                displayName = entry.alias
                            },
                            label = { Text(entry.alias) },
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                enabled = target.isNotBlank(),
                onClick = { onStart(target.trim(), displayName.trim().takeIf { it.isNotEmpty() }) },
            ) {
                Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("トークを開始")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("キャンセル") }
        },
    )
}

internal fun formatShortTime(epochMs: Long): String = runCatching {
    val formatter = DateTimeFormatter.ofPattern("HH:mm")
    Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()).format(formatter)
}.getOrDefault("")
