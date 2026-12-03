package dev.sorane.send.app

import android.net.Uri
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.KeyboardType
import dev.sorane.send.StorageBucketRegistration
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
    var showStorage by rememberSaveable { mutableStateOf(false) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(state.statusMessage, state.errorMessage) {
        val msg = state.errorMessage ?: state.statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearBanner()
        }
    }

    if (showStorage) StorageBucketDialog(state, viewModel) { showStorage = false }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("soraneSend") },
                actions = {
                    if (selectedTab == 0) {
                        IconButton(onClick = { viewModel.refreshInbox() }) {
                            Icon(Icons.Default.Refresh, contentDescription = "Refresh inbox")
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
                    label = { Text("Inbox") },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.AutoMirrored.Filled.Send, contentDescription = null) },
                    label = { Text("Send") },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Key, contentDescription = null) },
                    label = { Text("Identity") },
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
                    savedIds = state.savedAttachments,
                    onSave = viewModel::saveAttachment,
                    verifiedOid4vpResults = state.verifiedOid4vpResults,
                    onRefresh = { viewModel.refreshInbox() },
                    onAck = { viewModel.ackEnvelope(it) },
                    onPresentOid4vp = { senderDid, reqJson ->
                        viewModel.presentAndRespondOid4vp(context, senderDid, reqJson)
                    },
                    onVerifyOid4vp = { envelopeId, senderDid, respJson ->
                        viewModel.verifyOid4vpResponse(envelopeId, senderDid, respJson)
                    },
                )
                1 -> SendTab(
                    state = state,
                    onSendText = { to, msg -> viewModel.sendText(to, msg) },
                    onSendFile = viewModel::sendUriAttachment,
                    onStorage = { showStorage = true; viewModel.loadStorageBuckets() },
                    onSendOid4vpRequest = { to, docType, ns, claims, origin ->
                        viewModel.sendOid4vpRequest(to, docType, ns, claims, origin)
                    },
                )
                2 -> IdentityTab(
                    state = state,
                    activity = activity,
                    onUpdateRelay = { viewModel.updateRelayUrl(it) },
                    onPublishManifest = { viewModel.publishManifest() },
                    onBindAlias = { alias, name -> viewModel.bindAlias(alias, name) },
                    onUpdateIacaPem = { viewModel.updateTrustedIacaPem(it) },
                )
            }
        }
    }
}

@Composable
private fun InboxTab(
    items: List<InboxItem>,
    ackedIds: Set<String>,
    savedIds: Set<String>,
    onSave: (InboxItem, Uri) -> Unit,
    verifiedOid4vpResults: Map<String, String>,
    onRefresh: () -> Unit,
    onAck: (String) -> Unit,
    onPresentOid4vp: (String, String) -> Unit,
    onVerifyOid4vp: (String, String, String) -> Unit,
) {
    var pendingId by rememberSaveable { mutableStateOf<String?>(null) }
    val savePicker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val item = items.find { it.envelopeId == pendingId }
        if (item != null && uri != null) onSave(item, uri)
        pendingId = null
    }
    if (items.isEmpty()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("Your inbox is empty", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(12.dp))
            Button(onClick = onRefresh) {
                Icon(Icons.Default.Refresh, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Refresh inbox")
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
                    val verifiedSummary = verifiedOid4vpResults[item.envelopeId]
                    if (verifiedSummary != null) {
                        Text(
                            text = "Verified mdoc:\n$verifiedSummary",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        Spacer(Modifier.height(8.dp))
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    ) {
                        if (item.payload.kind == "oid4vp.request" && payloadBody is DeliveryBody.Text) {
                            Button(onClick = { onPresentOid4vp(item.senderDid, payloadBody.text) }) {
                                Text("Present digital credential")
                            }
                        }
                        val filename = when (payloadBody) {
                            is DeliveryBody.Blob -> payloadBody.blobRef.filename
                            is DeliveryBody.Inline -> item.payload.filename ?: "attachment.bin"
                            else -> null
                        }
                        if (filename != null) {
                            OutlinedButton(onClick = {
                                pendingId = item.envelopeId
                                savePicker.launch(filename.substringAfterLast('/').substringAfterLast('\\').ifBlank { "attachment.bin" })
                            }) { Text("Save") }
                        }
                        if (item.payload.kind == "oid4vp.response" && payloadBody is DeliveryBody.Text) {
                            Button(onClick = { onVerifyOid4vp(item.envelopeId, item.senderDid, payloadBody.text) }) {
                                Text("Verify mdoc")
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
                                Text("Acknowledged", style = MaterialTheme.typography.labelLarge)
                            }
                        } else {
                            OutlinedButton(onClick = { onAck(item.envelopeId) }, enabled = filename == null || item.envelopeId in savedIds) {
                                Text("Acknowledge")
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
    onSendFile: (String, Uri, String?) -> Unit,
    onStorage: () -> Unit,
    onSendOid4vpRequest: (String, String, String, List<String>, String?) -> Unit,
) {
    var recipient by rememberSaveable { mutableStateOf("") }
    var messageText by rememberSaveable { mutableStateOf("") }
    var storageId by rememberSaveable(state.relayUrl) { mutableStateOf<String?>(null) }
    var docType by rememberSaveable { mutableStateOf("org.iso.18013.5.1.mDL") }
    var namespace by rememberSaveable { mutableStateOf("org.iso.18013.5.1") }
    var claimsCsv by rememberSaveable { mutableStateOf("family_name, given_name") }
    var expectedOrigin by remember(state.appOrigin) { mutableStateOf(state.appOrigin) }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent(),
    ) { uri: Uri? ->
        if (uri != null && recipient.isNotBlank()) {
            onSendFile(recipient, uri, storageId?.takeIf { id -> state.buckets?.buckets?.any { it.id == id && it.active } == true })
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = recipient,
                onValueChange = { recipient = it },
                label = { Text("Recipient (KeyHash, DID, alias, or 'self')") },
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedButton(onClick = { recipient = state.keyHash }) {
                Text("Self")
            }
        }

        OutlinedButton(onClick = onStorage, enabled = !state.isLoading) { Text("Manage S3 buckets") }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AssistChip(onClick = { storageId = null }, label = { Text(if (storageId == null) "✓ Default" else "Default") })
            state.buckets?.buckets?.filter { it.active }?.forEach { bucket ->
                AssistChip(onClick = { storageId = bucket.id },
                    label = { Text(if (storageId == bucket.id) "✓ ${bucket.label}" else bucket.label) })
            }
        }

        if (state.tofuEntries.isNotEmpty()) {
            Text("Saved recipients", style = MaterialTheme.typography.labelMedium)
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
            label = { Text("Message to encrypt") },
            modifier = Modifier
                .fillMaxWidth()
                .height(120.dp),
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
                Text("Send file")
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
                Text("Send message")
            }
        }

        HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

        Text("OID4VP Credential Request (DC API / Multipaz)", style = MaterialTheme.typography.titleSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AssistChip(
                onClick = {
                    docType = "org.iso.18013.5.1.mDL"
                    namespace = "org.iso.18013.5.1"
                    claimsCsv = "family_name, given_name"
                },
                label = { Text("mDL") },
            )
            AssistChip(
                onClick = {
                    docType = "eu.europa.ec.eudi.pid.1"
                    namespace = "eu.europa.ec.eudi.pid.1"
                    claimsCsv = "family_name, given_name"
                },
                label = { Text("EU PID") },
            )
        }
        OutlinedTextField(
            value = docType,
            onValueChange = { docType = it },
            label = { Text("docType") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = namespace,
            onValueChange = { namespace = it },
            label = { Text("namespace") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = claimsCsv,
            onValueChange = { claimsCsv = it },
            label = { Text("Claims (comma-separated)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = expectedOrigin,
            onValueChange = { expectedOrigin = it },
            label = { Text("Expected Origin (android:apk-key-hash:...)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Button(
            onClick = {
                val target = recipient.ifBlank { "self" }
                val claims = claimsCsv.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                onSendOid4vpRequest(target, docType, namespace, claims, expectedOrigin)
            },
            enabled = docType.isNotBlank() && namespace.isNotBlank() && claimsCsv.isNotBlank() && !state.isLoading,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Send OID4VP Request")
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
    onUpdateIacaPem: (String) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var relayInput by remember(state.relayUrl) { mutableStateOf(state.relayUrl) }
    var aliasInput by rememberSaveable { mutableStateOf("") }
    var displayNameInput by rememberSaveable { mutableStateOf("") }
    var iacaPemInput by remember(state.trustedIacaPem) { mutableStateOf(state.trustedIacaPem) }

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
                Text("Keys (ES256 + X-Wing)", style = MaterialTheme.typography.titleSmall)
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
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "Origin: ${state.appOrigin}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.weight(1f),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    IconButton(onClick = { clipboard.setText(AnnotatedString(state.appOrigin)) }) {
                        Icon(Icons.Default.ContentCopy, contentDescription = "Copy App Origin")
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
            label = { Text("Relay URL") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(
                onClick = { onUpdateRelay(relayInput) },
                modifier = Modifier.weight(1f),
            ) {
                Text("Save relay")
            }
            Button(
                onClick = onPublishManifest,
                enabled = !state.isLoading,
                modifier = Modifier.weight(1f),
            ) {
                Text("Publish manifest")
            }
        }

        HorizontalDivider()

        PhysicalCardPanel(activity)
        val uriHandler = LocalUriHandler.current
        TextButton(onClick = { uriHandler.openUri("https://send.sorane.dev/android/privacy/") }) {
            Text("Privacy policy")
        }

        HorizontalDivider()

        Text("Trusted IACA Root PEM (Multipaz / Test)", style = MaterialTheme.typography.titleSmall)
        OutlinedTextField(
            value = iacaPemInput,
            onValueChange = { iacaPemInput = it },
            label = { Text("-----BEGIN CERTIFICATE----- ...") },
            modifier = Modifier
                .fillMaxWidth()
                .height(120.dp),
        )
        OutlinedButton(
            onClick = { onUpdateIacaPem(iacaPemInput) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Save IACA Root PEM")
        }

        HorizontalDivider()

        Text("Discovery alias", style = MaterialTheme.typography.titleSmall)
        OutlinedTextField(
            value = aliasInput,
            onValueChange = { aliasInput = it },
            label = { Text("Alias (e.g. alice)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = displayNameInput,
            onValueChange = { displayNameInput = it },
            label = { Text("Display name (optional)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Button(
            onClick = { onBindAlias(aliasInput, displayNameInput) },
            enabled = aliasInput.isNotBlank() && !state.isLoading,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Register alias")
        }
    }
}

@Composable
private fun StorageBucketDialog(state: SendUiState, viewModel: SendViewModel, onClose: () -> Unit) {
    var label by remember { mutableStateOf("") }
    var endpoint by remember { mutableStateOf("") }
    var bucket by remember { mutableStateOf("") }
    var region by remember { mutableStateOf("") }
    var accessKey by remember { mutableStateOf("") }
    var secretKey by remember { mutableStateOf("") }
    var pathStyle by remember { mutableStateOf(true) }
    androidx.compose.material3.AlertDialog(
        onDismissRequest = onClose,
        title = { Text("S3 buckets") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                state.buckets?.buckets?.filter { it.active }?.forEach { profile ->
                    Text("${profile.label} · ${profile.maxFileBytes / 1_000_000_000} GB")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(enabled = !state.isLoading && state.buckets?.defaultId != profile.id,
                            onClick = { viewModel.setDefaultStorageBucket(profile.id) }) { Text("Set as default") }
                        OutlinedButton(enabled = !state.isLoading,
                            onClick = { viewModel.disableStorageBucket(profile.id) }) { Text("Disable") }
                    }
                }
                if (state.buckets?.defaultId != null) {
                    OutlinedButton(enabled = !state.isLoading,
                        onClick = { viewModel.setDefaultStorageBucket(null) }) { Text("Clear default") }
                }
                OutlinedTextField(label, { label = it }, label = { Text("Display name") })
                OutlinedTextField(endpoint, { endpoint = it }, label = { Text("HTTPS endpoint") })
                OutlinedTextField(bucket, { bucket = it }, label = { Text("Bucket name") })
                OutlinedTextField(region, { region = it }, label = { Text("Region") })
                OutlinedTextField(accessKey, { accessKey = it }, label = { Text("Access key") })
                OutlinedTextField(secretKey, { secretKey = it }, label = { Text("Secret access key") },
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                androidx.compose.material3.FilterChip(selected = pathStyle, onClick = { pathStyle = !pathStyle },
                    label = { Text("Use path-style signing") })
                Button(enabled = !state.isLoading && listOf(label, endpoint, bucket, region, accessKey, secretKey).all { it.isNotBlank() },
                    onClick = {
                        viewModel.addStorageBucket(StorageBucketRegistration(label, endpoint, bucket, region, pathStyle, accessKey, secretKey))
                        accessKey = ""
                        secretKey = ""
                    }) { Text("Register") }
            }
        },
        confirmButton = { OutlinedButton(onClick = onClose) { Text("Close") } },
    )
}
