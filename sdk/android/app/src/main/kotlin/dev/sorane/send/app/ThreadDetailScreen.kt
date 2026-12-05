// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.RequestQuote
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.withResumed
import dev.sorane.send.InboxItem
import dev.sorane.send.StatutoryBasisDto
import dev.sorane.send.StorageBuckets
import dev.sorane.send.android.PasskeyPortraitStore
import dev.sorane.send.android.PhysicalCardKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThreadDetailScreen(
    activity: ComponentActivity,
    thread: ConversationThread,
    inboxById: Map<String, InboxItem>,
    buckets: StorageBuckets?,
    appOrigin: String,
    isLoading: Boolean,
    snackbarHostState: SnackbarHostState,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
    onSendText: (String) -> Unit,
    onSendFile: (Uri, String?) -> Unit,
    onSaveAttachment: (InboxItem, Uri) -> Unit,
    onAck: (String) -> Unit,
    onSendOid4vpRequest: (String, String, List<String>, String?, StatutoryBasisDto?) -> Unit,
    onPresentOsWalletOid4vp: (String, String, String) -> Unit,
    onSendSelectiveDisclosure: (String?, String, String, Map<String, String>) -> Unit,
    onVerifyOid4vp: (String, String, String) -> Unit,
) {
    var messageInput by rememberSaveable(thread.peer.peerId) { mutableStateOf("") }
    var showActionTray by rememberSaveable(thread.peer.peerId) { mutableStateOf(false) }
    var selectedStorageId by rememberSaveable(thread.peer.peerId) { mutableStateOf<String?>(null) }
    var showOid4vpComposer by rememberSaveable { mutableStateOf(false) }
    var disclosureTargetMsg by remember { mutableStateOf<ThreadMessage?>(null) }
    var showManualDisclosure by remember { mutableStateOf(false) }
    var pendingSaveEnvelopeId by rememberSaveable { mutableStateOf<String?>(null) }

    val listState = rememberLazyListState()
    LaunchedEffect(thread.messages.size) {
        if (thread.messages.isNotEmpty()) {
            listState.animateScrollToItem(thread.messages.lastIndex)
        }
    }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            val activeStorage = selectedStorageId?.takeIf { id ->
                buckets?.buckets?.any { it.id == id && it.active } == true
            }
            onSendFile(uri, activeStorage)
            showActionTray = false
        }
    }

    val savePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val item = pendingSaveEnvelopeId?.let { inboxById[it] }
        if (item != null && uri != null) {
            onSaveAttachment(item, uri)
        }
        pendingSaveEnvelopeId = null
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "戻る")
                    }
                },
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        PeerAvatar(name = thread.peer.displayName, trustLevel = thread.peer.trustLevel, sizeDp = 36)
                        Column {
                            Text(
                                text = thread.peer.displayName,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            val trustText = when (thread.peer.trustLevel) {
                                "verified" -> "組織検証済み · E2EE保護"
                                "self" -> "自分宛て暗号化メモ"
                                else -> "TOFU 検証済み · E2EE保護"
                            }
                            Text(
                                text = trustText,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Default.Refresh, contentDescription = "更新")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            Surface(
                tonalElevation = 3.dp,
                color = MaterialTheme.colorScheme.surface,
                modifier = Modifier
                    .navigationBarsPadding()
                    .imePadding(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    AnimatedVisibility(visible = showActionTray) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { filePicker.launch("*/*") },
                                    enabled = !isLoading,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Icon(Icons.Default.AttachFile, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("ファイル", maxLines = 1)
                                }
                                OutlinedButton(
                                    onClick = {
                                        showActionTray = false
                                        showManualDisclosure = true
                                    },
                                    enabled = !isLoading,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Icon(Icons.Default.Badge, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("証明書提示", maxLines = 1)
                                }
                            }
                            OutlinedButton(
                                onClick = {
                                    showActionTray = false
                                    showOid4vpComposer = true
                                },
                                enabled = !isLoading,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Icon(Icons.Default.RequestQuote, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("証明書提示をリクエスト（OID4VP）")
                            }
                            val activeBuckets = buckets?.buckets?.filter { it.active }.orEmpty()
                            if (activeBuckets.isNotEmpty()) {
                                Row(
                                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    FilterChip(
                                        selected = selectedStorageId == null,
                                        onClick = { selectedStorageId = null },
                                        label = { Text("添付先: Default") },
                                    )
                                    activeBuckets.forEach { b ->
                                        FilterChip(
                                            selected = selectedStorageId == b.id,
                                            onClick = { selectedStorageId = b.id },
                                            label = { Text(b.label) },
                                        )
                                    }
                                }
                            }
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        IconButton(onClick = { showActionTray = !showActionTray }) {
                            Icon(
                                imageVector = if (showActionTray) Icons.Default.Close else Icons.Default.Add,
                                contentDescription = "添付・証明書メニュー",
                            )
                        }
                        OutlinedTextField(
                            value = messageInput,
                            onValueChange = { messageInput = it },
                            placeholder = { Text("メッセージを入力...") },
                            singleLine = false,
                            maxLines = 4,
                            shape = RoundedCornerShape(24.dp),
                            modifier = Modifier.weight(1f),
                        )
                        Surface(
                            shape = CircleShape,
                            color = if (messageInput.isNotBlank() && !isLoading) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.surfaceVariant
                            },
                        ) {
                            IconButton(
                                enabled = messageInput.isNotBlank() && !isLoading,
                                onClick = {
                                    val text = messageInput.trim()
                                    if (text.isNotEmpty()) {
                                        onSendText(text)
                                        messageInput = ""
                                    }
                                },
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.Send,
                                    contentDescription = "送信",
                                    tint = if (messageInput.isNotBlank() && !isLoading) {
                                        MaterialTheme.colorScheme.onPrimary
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                )
                            }
                        }
                    }
                }
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            if (isLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                item(key = "e2ee-banner") {
                    Spacer(Modifier.height(6.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant,
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Lock,
                                    contentDescription = null,
                                    modifier = Modifier.size(13.dp),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = "端末間でエンドツーエンド暗号化（COSE / X-Wing）されています",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }

                items(thread.messages, key = { it.id }) { msg ->
                    ThreadMessageBubble(
                        message = msg,
                        peerDid = thread.peer.did,
                        hasDownloadableInboxItem = inboxById.containsKey(msg.id),
                        onSaveFile = {
                            val item = inboxById[msg.id] ?: return@ThreadMessageBubble
                            pendingSaveEnvelopeId = item.envelopeId
                            val rawName = msg.filename ?: "attachment.bin"
                            val safeName = rawName.substringAfterLast('/').substringAfterLast('\\').ifBlank { "attachment.bin" }
                            savePicker.launch(safeName)
                        },
                        onAck = { onAck(msg.id) },
                        onOpenSelectiveDisclosure = { disclosureTargetMsg = msg },
                        onVerifyOid4vp = {
                            val senderDid = thread.peer.did
                            val raw = msg.rawPayloadJson
                            if (senderDid != null && raw != null) {
                                onVerifyOid4vp(msg.id, senderDid, raw)
                            }
                        },
                    )
                }

                item(key = "bottom-spacer") { Spacer(Modifier.height(10.dp)) }
            }
        }
    }

    if (showOid4vpComposer) {
        Oid4vpRequestComposerDialog(
            defaultOrigin = appOrigin,
            onDismiss = { showOid4vpComposer = false },
            onSend = { docType, ns, claims, origin, basis ->
                showOid4vpComposer = false
                onSendOid4vpRequest(docType, ns, claims, origin, basis)
            },
        )
    }

    val activeDisclosureRequest = disclosureTargetMsg
    if (activeDisclosureRequest != null || showManualDisclosure) {
        SelectiveDisclosureDialog(
            activity = activity,
            peerDisplayName = thread.peer.displayName,
            peerDid = thread.peer.did,
            requestMessage = activeDisclosureRequest,
            onDismiss = {
                disclosureTargetMsg = null
                showManualDisclosure = false
            },
            onPresentViaOsWallet = { reqMsg ->
                val senderDid = thread.peer.did
                val raw = reqMsg.rawPayloadJson
                disclosureTargetMsg = null
                showManualDisclosure = false
                if (senderDid != null && raw != null) {
                    onPresentOsWalletOid4vp(reqMsg.id, senderDid, raw)
                }
            },
            onSubmitLocalDisclosure = { sourceLabel, docKind, selectedClaims ->
                val reqId = activeDisclosureRequest?.id
                disclosureTargetMsg = null
                showManualDisclosure = false
                onSendSelectiveDisclosure(reqId, sourceLabel, docKind, selectedClaims)
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ThreadMessageBubble(
    message: ThreadMessage,
    peerDid: String?,
    hasDownloadableInboxItem: Boolean,
    onSaveFile: () -> Unit,
    onAck: () -> Unit,
    onOpenSelectiveDisclosure: () -> Unit,
    onVerifyOid4vp: () -> Unit,
) {
    val isOut = message.direction == "out"
    val alignment = if (isOut) Alignment.End else Alignment.Start

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = alignment,
    ) {
        when (message.kind) {
            "oid4vp.request" -> {
                val parsed = remember(message.rawPayloadJson) {
                    CredentialPayloadCodec.parseOid4vpRequest(message.rawPayloadJson)
                }
                Card(
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(
                        1.dp,
                        if (message.fulfilled) SoraneVerifiedGreen.copy(alpha = 0.5f) else SoraneWarningAmber.copy(alpha = 0.6f),
                    ),
                    modifier = Modifier.widthIn(max = 320.dp),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Default.Badge,
                                contentDescription = null,
                                tint = if (message.fulfilled) SoraneVerifiedGreen else SoraneWarningAmber,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = if (isOut) "証明書提示をリクエストしました" else "証明書提示リクエスト",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        if (parsed.docType != null) {
                            Text(
                                text = "種別: ${parsed.docType}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (!parsed.statutoryPurpose.isNullOrBlank() || !parsed.statutoryLawName.isNullOrBlank()) {
                            val legalLine = listOfNotNull(parsed.statutoryLawName, parsed.statutoryPurpose).joinToString(" / ")
                            Text(
                                text = "法定利用目的: $legalLine",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (parsed.claims.isNotEmpty()) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                parsed.claims.forEach { claim ->
                                    Surface(
                                        shape = RoundedCornerShape(8.dp),
                                        color = if (claim.sensitive) {
                                            SoraneSensitiveRose.copy(alpha = 0.14f)
                                        } else {
                                            MaterialTheme.colorScheme.surfaceVariant
                                        },
                                    ) {
                                        Text(
                                            text = if (claim.sensitive) "⚠ ${claim.label}" else claim.label,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                            style = MaterialTheme.typography.labelSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            color = if (claim.sensitive) SoraneSensitiveRose else MaterialTheme.colorScheme.onSurface,
                                        )
                                    }
                                }
                            }
                        }
                        if (!isOut) {
                            if (message.fulfilled) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.CheckCircle,
                                        contentDescription = null,
                                        tint = SoraneVerifiedGreen,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Text(
                                        text = "提示済み",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = SoraneVerifiedGreen,
                                        fontWeight = FontWeight.Bold,
                                    )
                                }
                            } else {
                                Button(
                                    onClick = onOpenSelectiveDisclosure,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("ウォレットから選択して提示")
                                }
                            }
                        }
                        BubbleFooter(message, isOut, onAck = if (!isOut) onAck else null)
                    }
                }
            }

            "oid4vp.response" -> {
                Card(
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, SoraneVerifiedGreen.copy(alpha = 0.45f)),
                    modifier = Modifier.widthIn(max = 320.dp),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Default.Verified,
                                contentDescription = null,
                                tint = SoraneVerifiedGreen,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = if (message.verifiedSummary != null) "検証済み証明書（mdoc）" else "証明書レスポンス（OID4VP）",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        if (message.verifiedSummary != null) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = message.verifiedSummary,
                                    modifier = Modifier.padding(10.dp),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                        } else if (!isOut && peerDid != null) {
                            Button(onClick = onVerifyOid4vp, modifier = Modifier.fillMaxWidth()) {
                                Text("mdoc 署名を検証")
                            }
                        }
                        BubbleFooter(message, isOut, onAck = if (!isOut) onAck else null)
                    }
                }
            }

            CredentialPayloadCodec.KIND_SELECTIVE_DISCLOSURE -> {
                var revealSensitive by remember(message.id) { mutableStateOf(false) }
                val containerColor = if (isOut) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surface
                val contentColor = if (isOut) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface
                Card(
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(containerColor = containerColor),
                    border = if (isOut) null else BorderStroke(1.dp, SoraneVerifiedGreen.copy(alpha = 0.45f)),
                    modifier = Modifier.widthIn(max = 310.dp),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Default.Badge,
                                contentDescription = null,
                                tint = contentColor,
                                modifier = Modifier.size(17.dp),
                            )
                            Text(
                                text = if (isOut) "証明書を選択的開示しました" else "選択的開示を受信しました",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = contentColor,
                            )
                        }
                        message.disclosureSource?.let { src ->
                            Text(
                                text = "ソース: $src",
                                style = MaterialTheme.typography.labelSmall,
                                color = contentColor.copy(alpha = 0.85f),
                            )
                        }
                        if (message.disclosedClaims.isNotEmpty()) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = if (isOut) Color.White.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(10.dp),
                                    verticalArrangement = Arrangement.spacedBy(5.dp),
                                ) {
                                    message.disclosedClaims.forEach { (k, v) ->
                                        val sensitive = CredentialPayloadCodec.isSensitiveClaimKey(k)
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Text(
                                                text = CredentialPayloadCodec.friendlyClaimLabel(k),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = contentColor.copy(alpha = 0.8f),
                                            )
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Text(
                                                    text = if (sensitive && !revealSensitive) {
                                                        "•••• •••• ••••"
                                                    } else if (sensitive) {
                                                        formatMyNumberDigits(v)
                                                    } else {
                                                        v
                                                    },
                                                    style = MaterialTheme.typography.bodySmall,
                                                    fontWeight = FontWeight.Bold,
                                                    fontFamily = if (sensitive) FontFamily.Monospace else FontFamily.Default,
                                                    color = contentColor,
                                                )
                                                if (sensitive) {
                                                    IconButton(
                                                        onClick = { revealSensitive = !revealSensitive },
                                                        modifier = Modifier.size(28.dp),
                                                    ) {
                                                        Icon(
                                                            imageVector = if (revealSensitive) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                                            contentDescription = "表示切替",
                                                            tint = contentColor,
                                                            modifier = Modifier.size(16.dp),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        BubbleFooter(message, isOut, tint = contentColor.copy(alpha = 0.85f), onAck = if (!isOut) onAck else null)
                    }
                }
            }

            "blob", "inline" -> {
                Card(
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.widthIn(max = 310.dp),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.primaryContainer,
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Description,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.padding(8.dp),
                                )
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = message.filename ?: "attachment.bin",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                val meta = buildString {
                                    message.fileSize?.let { append("${formatByteSize(it)} · ") }
                                    append("E2EE 暗号化添付")
                                }
                                Text(
                                    text = meta,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        if (!isOut) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedButton(
                                    onClick = onSaveFile,
                                    enabled = hasDownloadableInboxItem,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text(if (message.saved) "保存済み" else "復号して保存")
                                }
                                if (message.acked) {
                                    OutlinedButton(onClick = {}, enabled = false, modifier = Modifier.weight(1f)) {
                                        Text("受領確認済")
                                    }
                                } else {
                                    Button(
                                        onClick = onAck,
                                        enabled = message.saved,
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Text("受領確認")
                                    }
                                }
                            }
                        } else {
                            BubbleFooter(message, isOut = true, onAck = null)
                        }
                    }
                }
            }

            else -> {
                val bubbleShape = RoundedCornerShape(
                    topStart = 18.dp,
                    topEnd = 18.dp,
                    bottomStart = if (isOut) 18.dp else 4.dp,
                    bottomEnd = if (isOut) 4.dp else 18.dp,
                )
                Surface(
                    shape = bubbleShape,
                    color = if (isOut) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surface,
                    border = if (isOut) null else BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.widthIn(max = 300.dp),
                ) {
                    Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                        Text(
                            text = message.text.orEmpty(),
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (isOut) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(4.dp))
                        BubbleFooter(
                            message = message,
                            isOut = isOut,
                            tint = if (isOut) {
                                MaterialTheme.colorScheme.onPrimary.copy(alpha = 0.8f)
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            onAck = if (!isOut) onAck else null,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun BubbleFooter(
    message: ThreadMessage,
    isOut: Boolean,
    tint: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    onAck: (() -> Unit)?,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (!isOut && !message.acked && onAck != null) {
            Text(
                text = "受領確認する",
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier
                    .clickable(onClick = onAck)
                    .padding(end = 10.dp),
            )
        } else if (!isOut && message.acked) {
            Text(
                text = "受領済 · ",
                fontSize = 11.sp,
                color = tint,
            )
        }
        Text(
            text = formatShortTime(message.timestampMs) + if (isOut) " ✓" else "",
            fontSize = 11.sp,
            color = tint,
        )
    }
}

private enum class DisclosureSource { OS_WALLET, LOCAL_VAULT }

@Composable
private fun SelectiveDisclosureDialog(
    activity: ComponentActivity,
    peerDisplayName: String,
    peerDid: String?,
    requestMessage: ThreadMessage?,
    onDismiss: () -> Unit,
    onPresentViaOsWallet: (ThreadMessage) -> Unit,
    onSubmitLocalDisclosure: (String, String, Map<String, String>) -> Unit,
) {
    val store = remember(activity) { PasskeyPortraitStore(activity) }
    val scope = rememberCoroutineScope()

    val parsedReq = remember(requestMessage?.rawPayloadJson) {
        CredentialPayloadCodec.parseOid4vpRequest(requestMessage?.rawPayloadJson)
    }

    var source by remember {
        mutableStateOf(
            if (requestMessage != null && !parsedReq.requestsIndividualNumber) {
                DisclosureSource.OS_WALLET
            } else {
                DisclosureSource.LOCAL_VAULT
            },
        )
    }
    var unlockedCards by remember { mutableStateOf<PasskeyPortraitStore.SavedCards?>(null) }
    var selectedCardKind by remember { mutableStateOf(PhysicalCardKind.MY_NUMBER_CARD) }
    val checkedClaims = remember { mutableStateMapOf<String, Boolean>() }
    var busy by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    // Clear unlocked card data if the activity pauses.
    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE) {
                unlockedCards = null
            }
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer) }
    }

    fun initializeChecksFor(profile: PasskeyPortraitStore.SavedCardProfile) {
        checkedClaims.clear()
        val reqKeys = parsedReq.claims.map { it.key.lowercase() }.toSet()
        fun defaultChecked(vararg aliases: String): Boolean =
            if (reqKeys.isEmpty()) aliases.first() == "name" else aliases.any { it in reqKeys }

        if (!profile.name.isNullOrBlank()) checkedClaims["name"] = defaultChecked("name", "full_name", "family_name", "given_name")
        if (!profile.dateOfBirth.isNullOrBlank()) checkedClaims["date_of_birth"] = defaultChecked("date_of_birth", "birth_date")
        if (!profile.address.isNullOrBlank()) checkedClaims["address"] = defaultChecked("address", "resident_address")
        if (!profile.sex.isNullOrBlank()) checkedClaims["sex"] = defaultChecked("sex", "gender")
        if (!profile.nationality.isNullOrBlank()) checkedClaims["nationality"] = defaultChecked("nationality")
        if (!profile.expiryDate.isNullOrBlank()) checkedClaims["expiry_date"] = defaultChecked("expiry_date")
        if (!profile.individualNumber.isNullOrBlank()) {
            // Individual Number is only pre-checked when explicitly requested.
            checkedClaims["individual_number"] = defaultChecked("individual_number", "my_number", "personal_number")
        }
    }

    fun unlockVault() {
        busy = true
        errorMsg = null
        scope.launch {
            try {
                val loaded = store.loadCards(activity)
                activity.lifecycle.withResumed {
                    unlockedCards = loaded
                    val firstKind = when {
                        loaded.profiles.containsKey(PhysicalCardKind.MY_NUMBER_CARD) -> PhysicalCardKind.MY_NUMBER_CARD
                        else -> loaded.profiles.keys.firstOrNull()
                    }
                    if (firstKind != null) {
                        selectedCardKind = firstKind
                        initializeChecksFor(loaded.profiles.getValue(firstKind))
                    } else if (loaded.hasUnreadablePassport) {
                        errorMsg = "保存した電子旅券のデータを読み出せません。ウォレットタブから旅券を再読取してください。"
                    } else {
                        errorMsg = "端末内ウォレットに保存済みの証明書がありません。ウォレットタブからNFC取り込みを行ってください。"
                    }
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                errorMsg = portraitOperationMessage(error, "復号")
            } finally {
                busy = false
            }
        }
    }

    val activeProfile = unlockedCards?.profiles?.get(selectedCardKind)
    val individualNumberChecked = checkedClaims["individual_number"] == true

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text("証明書の選択的開示") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 460.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text("提示先", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(peerDisplayName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    }
                }

                if (requestMessage != null && peerDid != null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = source == DisclosureSource.OS_WALLET,
                            onClick = { source = DisclosureSource.OS_WALLET },
                            label = { Text("OS Wallet (DC API)") },
                        )
                        FilterChip(
                            selected = source == DisclosureSource.LOCAL_VAULT,
                            onClick = { source = DisclosureSource.LOCAL_VAULT },
                            label = { Text("端末内ウォレット") },
                        )
                    }
                }

                if (source == DisclosureSource.OS_WALLET && requestMessage != null) {
                    Text(
                        text = "AndroidのDigital Credentials API（カード代替電磁的記録 / Multipaz 等）を呼び出して署名付きmdocレスポンスを送信します。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    if (busy) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                    if (unlockedCards == null) {
                        Text(
                            text = "Passkeyでウォレットを復号し、相手に開示する項目だけを選択してE2EE送信します。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Button(
                            enabled = !busy,
                            onClick = { unlockVault() },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Icon(Icons.Default.LockOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Passkey でウォレットを開く")
                        }
                    } else if (activeProfile != null) {
                        val availableKinds = unlockedCards!!.profiles.keys.toList()
                        if (availableKinds.size > 1) {
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                availableKinds.forEach { k ->
                                    FilterChip(
                                        selected = selectedCardKind == k,
                                        onClick = {
                                            selectedCardKind = k
                                            unlockedCards?.profiles?.get(k)?.let { initializeChecksFor(it) }
                                        },
                                        label = { Text(k.displayName()) },
                                    )
                                }
                            }
                        }

                        Text("開示する項目を選択（チェックした項目のみ送信）", style = MaterialTheme.typography.labelMedium)

                        val rows = buildList<Triple<String, String, Boolean>> {
                            activeProfile.name?.let { add(Triple("name", it, false)) }
                            activeProfile.dateOfBirth?.let { add(Triple("date_of_birth", it, false)) }
                            activeProfile.address?.let { add(Triple("address", it, false)) }
                            activeProfile.sex?.let { add(Triple("sex", formatSexLabel(it), false)) }
                            activeProfile.nationality?.let { add(Triple("nationality", it, false)) }
                            activeProfile.expiryDate?.let { add(Triple("expiry_date", it, false)) }
                            activeProfile.individualNumber?.let { add(Triple("individual_number", it, true)) }
                        }

                        if (rows.isEmpty()) {
                            Text(
                                text = "このカードには属性データが保存されていません（顔写真のみ）。ウォレットから再スキャンすると属性を保存できます。",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        } else {
                            rows.forEach { (key, value, sensitive) ->
                                val isChecked = checkedClaims[key] == true
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = if (sensitive && isChecked) {
                                        SoraneSensitiveRose.copy(alpha = 0.1f)
                                    } else {
                                        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                                    },
                                    border = if (sensitive && isChecked) {
                                        BorderStroke(1.dp, SoraneSensitiveRose.copy(alpha = 0.5f))
                                    } else {
                                        null
                                    },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { checkedClaims[key] = !isChecked },
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Checkbox(
                                            checked = isChecked,
                                            onCheckedChange = { checkedClaims[key] = it },
                                        )
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = CredentialPayloadCodec.friendlyClaimLabel(key) +
                                                    if (sensitive) " 【特定個人情報】" else "",
                                                style = MaterialTheme.typography.labelMedium,
                                                fontWeight = FontWeight.Bold,
                                                color = if (sensitive) SoraneSensitiveRose else MaterialTheme.colorScheme.onSurface,
                                            )
                                            Text(
                                                text = if (sensitive) "•••• •••• ${value.takeLast(4)}" else value,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 2,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        if (individualNumberChecked) {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = SoraneWarningAmber.copy(alpha = 0.14f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(10.dp),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.Top,
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Warning,
                                        contentDescription = null,
                                        tint = SoraneWarningAmber,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Text(
                                        text = "個人番号（12桁）の開示が含まれています。法定利用目的と提示先を確認のうえ送信してください。",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                        }
                    }

                    errorMsg?.let { msg ->
                        Text(text = msg, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        },
        confirmButton = {
            if (source == DisclosureSource.OS_WALLET && requestMessage != null) {
                Button(onClick = { onPresentViaOsWallet(requestMessage) }) {
                    Text("OS Wallet で提示")
                }
            } else if (activeProfile != null) {
                val chosenMap = linkedMapOf<String, String>()
                if (checkedClaims["name"] == true) activeProfile.name?.let { chosenMap["name"] = it }
                if (checkedClaims["date_of_birth"] == true) activeProfile.dateOfBirth?.let { chosenMap["date_of_birth"] = it }
                if (checkedClaims["address"] == true) activeProfile.address?.let { chosenMap["address"] = it }
                if (checkedClaims["sex"] == true) activeProfile.sex?.let { chosenMap["sex"] = it }
                if (checkedClaims["nationality"] == true) activeProfile.nationality?.let { chosenMap["nationality"] = it }
                if (checkedClaims["expiry_date"] == true) activeProfile.expiryDate?.let { chosenMap["expiry_date"] = it }
                if (checkedClaims["individual_number"] == true) activeProfile.individualNumber?.let { chosenMap["individual_number"] = it }

                Button(
                    enabled = chosenMap.isNotEmpty() && !busy,
                    onClick = {
                        onSubmitLocalDisclosure(
                            "端末内ウォレット（${selectedCardKind.displayName()}）",
                            selectedCardKind.name,
                            chosenMap,
                        )
                    },
                ) {
                    Text("選択項目をE2EE送信")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("キャンセル") }
        },
    )
}

@Composable
private fun Oid4vpRequestComposerDialog(
    defaultOrigin: String,
    onDismiss: () -> Unit,
    onSend: (String, String, List<String>, String?, StatutoryBasisDto?) -> Unit,
) {
    var docType by rememberSaveable { mutableStateOf("org.iso.18013.5.1.mDL") }
    var namespace by rememberSaveable { mutableStateOf("org.iso.18013.5.1") }
    var claimsCsv by rememberSaveable { mutableStateOf("family_name, given_name") }
    var expectedOrigin by remember(defaultOrigin) { mutableStateOf(defaultOrigin) }
    var lawName by rememberSaveable { mutableStateOf("") }
    var provision by rememberSaveable { mutableStateOf("") }
    var purpose by rememberSaveable { mutableStateOf("") }

    val parsedClaims = claimsCsv.split(",").map { it.trim() }.filter { it.isNotEmpty() }
    val needsStatutoryBasis = parsedClaims.any { CredentialPayloadCodec.isSensitiveClaimKey(it) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("証明書提示をリクエスト") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    AssistChip(
                        onClick = {
                            docType = "jp.go.digital.mynumber.1"
                            namespace = "jp.go.digital.mynumber.1"
                            claimsCsv = "name, date_of_birth, address, individual_number"
                            lawName = "行政手続における特定の個人を識別するための番号の利用等に関する法律"
                            provision = "第14条第1項"
                            purpose = "法定調書・社会保険手続き"
                        },
                        label = { Text("マイナンバー提出") },
                    )
                    AssistChip(
                        onClick = {
                            docType = "org.iso.18013.5.1.mDL"
                            namespace = "org.iso.18013.5.1"
                            claimsCsv = "family_name, given_name"
                            lawName = ""
                            provision = ""
                            purpose = ""
                        },
                        label = { Text("mDL") },
                    )
                    AssistChip(
                        onClick = {
                            docType = "eu.europa.ec.eudi.pid.1"
                            namespace = "eu.europa.ec.eudi.pid.1"
                            claimsCsv = "family_name, given_name"
                            lawName = ""
                            provision = ""
                            purpose = ""
                        },
                        label = { Text("EU PID") },
                    )
                }
                OutlinedTextField(
                    value = docType,
                    onValueChange = { docType = it },
                    label = { Text("docType") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = namespace,
                    onValueChange = { namespace = it },
                    label = { Text("namespace") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = claimsCsv,
                    onValueChange = { claimsCsv = it },
                    label = { Text("要求項目（カンマ区切り）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (needsStatutoryBasis) {
                    OutlinedTextField(
                        value = lawName,
                        onValueChange = { lawName = it },
                        label = { Text("根拠法令（個人番号要求時は必須）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = provision,
                        onValueChange = { provision = it },
                        label = { Text("根拠条項（例: 第14条第1項）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = purpose,
                        onValueChange = { purpose = it },
                        label = { Text("法定利用目的（例: 法定調書作成）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                OutlinedTextField(
                    value = expectedOrigin,
                    onValueChange = { expectedOrigin = it },
                    label = { Text("Expected Origin") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            val basisValid = !needsStatutoryBasis ||
                (lawName.isNotBlank() && provision.isNotBlank() && purpose.isNotBlank())
            Button(
                enabled = docType.isNotBlank() && namespace.isNotBlank() && parsedClaims.isNotEmpty() && basisValid,
                onClick = {
                    val originVal = expectedOrigin.trim().takeIf { it.isNotEmpty() }
                    val basis = if (needsStatutoryBasis) {
                        StatutoryBasisDto(
                            lawName = lawName.trim(),
                            provision = provision.trim(),
                            purpose = purpose.trim(),
                            authorizedVerifierId = originVal ?: "android-app",
                        )
                    } else {
                        null
                    }
                    onSend(docType.trim(), namespace.trim(), parsedClaims, originVal, basis)
                },
            ) {
                Text("リクエスト送信")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("キャンセル") }
        },
    )
}

private fun formatByteSize(bytes: Long): String = when {
    bytes >= 1_000_000L -> String.format("%.1f MB", bytes / 1_000_000.0)
    bytes >= 1_000L -> String.format("%.1f KB", bytes / 1_000.0)
    else -> "$bytes B"
}
