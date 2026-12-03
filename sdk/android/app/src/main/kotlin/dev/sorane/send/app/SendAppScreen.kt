package dev.sorane.send.app

import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Inbox
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.sorane.send.DeliveryBody
import dev.sorane.send.InboxItem

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SendAppScreen(viewModel: SendViewModel, activity: ComponentActivity) {
    val state by viewModel.uiState.collectAsState()
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(state.statusMessage, state.errorMessage) {
        val msg = state.errorMessage ?: state.statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearBanner()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("soraneSend") },
                actions = {
                    if (selectedTab == 0) {
                        IconButton(onClick = { viewModel.refreshInbox() }) {
                            Icon(Icons.Default.Refresh, contentDescription = "受信トレイを更新")
                        }
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Inbox, contentDescription = null) },
                    label = { Text("受信") },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.AutoMirrored.Filled.Send, contentDescription = null) },
                    label = { Text("送信") },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Key, contentDescription = null) },
                    label = { Text("本人情報") },
                )
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            if (state.isLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            val context = LocalContext.current
            when (selectedTab) {
                0 -> InboxTab(
                    items = state.inbox,
                    ackedIds = state.ackedIds,
                    onRefresh = { viewModel.refreshInbox() },
                    onAck = { viewModel.ackEnvelope(it) },
                    onPresentOid4vp = { senderDid, reqJson ->
                        viewModel.presentAndRespondOid4vp(context, senderDid, reqJson)
                    },
                )
                1 -> SendTab(
                    state = state,
                    onSendText = { to, msg -> viewModel.sendText(to, msg) },
                    onSendFile = { to, uri -> viewModel.sendUriAttachment(to, uri) },
                )
                2 -> IdentityTab(
                    state = state,
                    activity = activity,
                    onUpdateRelay = { viewModel.updateRelayUrl(it) },
                    onPublishManifest = { viewModel.publishManifest() },
                    onBindAlias = { alias, name -> viewModel.bindAlias(alias, name) },
                )
            }
        }
    }
}

@Composable
private fun InboxTab(
    items: List<InboxItem>,
    ackedIds: Set<String>,
    onRefresh: () -> Unit,
    onAck: (String) -> Unit,
    onPresentOid4vp: (String, String) -> Unit,
) {
    if (items.isEmpty()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("受信したメッセージはありません", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(12.dp))
            Button(onClick = onRefresh) {
                Icon(Icons.Default.Refresh, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("受信トレイを更新")
            }
        }
        return
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        items(items, key = { it.envelopeId }) { item ->
            val isAcked = ackedIds.contains(item.envelopeId)
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "From: ${item.senderDid.take(28)}...",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.height(6.dp))
                    when (val body = item.payload.body) {
                        is DeliveryBody.Text -> {
                            Text(body.text, style = MaterialTheme.typography.bodyLarge)
                        }
                        is DeliveryBody.Inline -> {
                            Text(
                                "Inline attachment: ${item.payload.filename ?: item.docId} (${item.contentType})",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                        is DeliveryBody.Blob -> {
                            Text(
                                "Encrypted blob: ${body.blobRef.filename} (${body.blobRef.size} bytes)",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    val payloadBody = item.payload.body
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    ) {
                        if (item.payload.kind == "oid4vp.request" && payloadBody is DeliveryBody.Text) {
                            Button(onClick = { onPresentOid4vp(item.senderDid, payloadBody.text) }) {
                                Text("デジタル資格情報を提示")
                            }
                        }
                        if (isAcked) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    Icons.Default.CheckCircle,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                )
                                Spacer(Modifier.width(4.dp))
                                Text("受領済み", style = MaterialTheme.typography.labelLarge)
                            }
                        } else {
                            OutlinedButton(onClick = { onAck(item.envelopeId) }) {
                                Text("受領通知を送る")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SendTab(
    state: SendUiState,
    onSendText: (String, String) -> Unit,
    onSendFile: (String, Uri) -> Unit,
) {
    var recipient by rememberSaveable { mutableStateOf("") }
    var messageText by rememberSaveable { mutableStateOf("") }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent(),
    ) { uri: Uri? ->
        if (uri != null && recipient.isNotBlank()) {
            onSendFile(recipient, uri)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        OutlinedTextField(
            value = recipient,
            onValueChange = { recipient = it },
            label = { Text("宛先（鍵ハッシュ・別名・web:ドメイン）") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )

        if (state.tofuEntries.isNotEmpty()) {
            Text("登録済みの宛先", style = MaterialTheme.typography.labelMedium)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                state.tofuEntries.forEach { entry ->
                    AssistChip(
                        onClick = { recipient = entry.keyHash },
                        label = { Text(entry.alias) },
                    )
                }
            }
        }

        OutlinedTextField(
            value = messageText,
            onValueChange = { messageText = it },
            label = { Text("暗号化するメッセージ") },
            modifier = Modifier
                .fillMaxWidth()
                .height(160.dp),
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedButton(
                onClick = { filePicker.launch("*/*") },
                enabled = recipient.isNotBlank() && !state.isLoading,
                modifier = Modifier.weight(1f),
            ) {
                Icon(Icons.Default.AttachFile, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("ファイルを送る")
            }
            Button(
                onClick = {
                    onSendText(recipient, messageText)
                    messageText = ""
                },
                enabled = recipient.isNotBlank() && messageText.isNotBlank() && !state.isLoading,
                modifier = Modifier.weight(1f),
            ) {
                Icon(Icons.AutoMirrored.Filled.Send, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("メッセージを送る")
            }
        }
    }
}

@Composable
private fun IdentityTab(
    state: SendUiState,
    activity: ComponentActivity,
    onUpdateRelay: (String) -> Unit,
    onPublishManifest: () -> Unit,
    onBindAlias: (String, String?) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var relayInput by remember(state.relayUrl) { mutableStateOf(state.relayUrl) }
    var aliasInput by rememberSaveable { mutableStateOf("") }
    var displayNameInput by rememberSaveable { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("暗号鍵（ES256 + X-Wing）", style = MaterialTheme.typography.titleSmall)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "KeyHash: ${state.keyHash}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.weight(1f),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    IconButton(onClick = { clipboard.setText(AnnotatedString(state.keyHash)) }) {
                        Icon(Icons.Default.ContentCopy, contentDescription = "Copy KeyHash")
                    }
                }
                Text(
                    text = "DID: ${state.did.take(40)}...",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                )
                Text(
                    text = "Manifest seq: ${state.manifestSeq}",
                    style = MaterialTheme.typography.labelMedium,
                )
            }
        }

        OutlinedTextField(
            value = relayInput,
            onValueChange = { relayInput = it },
            label = { Text("リレーの URL") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(
                onClick = { onUpdateRelay(relayInput) },
                modifier = Modifier.weight(1f),
            ) {
                Text("リレーを保存")
            }
            Button(
                onClick = onPublishManifest,
                enabled = !state.isLoading,
                modifier = Modifier.weight(1f),
            ) {
                Text("宛先情報を公開")
            }
        }

        HorizontalDivider()

        PhysicalCardPanel(activity)
        val uriHandler = LocalUriHandler.current
        TextButton(onClick = { uriHandler.openUri("https://send.sorane.dev/android/privacy/") }) {
            Text("プライバシーポリシー")
        }

        HorizontalDivider()

        Text("宛先検索用の別名", style = MaterialTheme.typography.titleSmall)
        OutlinedTextField(
            value = aliasInput,
            onValueChange = { aliasInput = it },
            label = { Text("別名（例 alice）") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = displayNameInput,
            onValueChange = { displayNameInput = it },
            label = { Text("表示名（任意）") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Button(
            onClick = { onBindAlias(aliasInput, displayNameInput) },
            enabled = aliasInput.isNotBlank() && !state.isLoading,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("別名を登録")
        }
    }
}
