// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.filled.AccountBalanceWallet
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.sorane.send.StorageBucketRegistration

private const val CHATS_TAB = 0
private const val WALLET_TAB = 1
private const val GUIDE_TAB = 2

/**
 * Integrated Messenger × Wallet shell for soraneSend Android:
 * - Bottom navigation: トーク (Chats), AI (Local Guide), and ウォレット (Wallet).
 * - Top-right settings gear opens SettingsScreen (where cryptographic keys/DIDs/PEM are isolated).
 * - Selecting a thread transitions cleanly to ThreadDetailScreen.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SendAppScreen(
    viewModel: SendViewModel,
    activity: ComponentActivity,
    mikakiLinkCompleted: Boolean = false,
    onConsumeMikakiLinkCompleted: () -> Unit = {},
    onOpenProcedure: (String) -> Unit,
) {
    val state by viewModel.uiState.collectAsState()
    var selectedTab by rememberSaveable { mutableIntStateOf(CHATS_TAB) }
    var showSettings by rememberSaveable { mutableStateOf(false) }
    var showStorage by rememberSaveable { mutableStateOf(false) }
    var showChatSearch by rememberSaveable { mutableStateOf(false) }
    var showNewChatDialog by rememberSaveable { mutableStateOf(false) }
    var triggerWalletScan by rememberSaveable { mutableStateOf(false) }

    val snackbarHostState = remember { SnackbarHostState() }
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current

    LaunchedEffect(state.statusMessage, state.errorMessage) {
        val msg = state.errorMessage ?: state.statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearBanner()
        }
    }

    LaunchedEffect(mikakiLinkCompleted) {
        if (mikakiLinkCompleted) {
            selectedTab = WALLET_TAB
            viewModel.refreshWalletIndex()
            onConsumeMikakiLinkCompleted()
            snackbarHostState.showSnackbar(
                "Mikaki の確認画面から戻りました。連携状態は Mikaki（/identity）で確認できます。",
            )
        }
    }

    if (showStorage) {
        StorageBucketDialog(state, viewModel) { showStorage = false }
    }

    // Route 1: Settings Screen
    if (showSettings) {
        BackHandler { showSettings = false }
        SettingsScreen(
            state = state,
            snackbarHostState = snackbarHostState,
            onBack = { showSettings = false },
            onOpenStorage = {
                showStorage = true
                viewModel.loadStorageBuckets()
            },
            onBindAlias = { alias, name -> viewModel.bindAlias(alias, name) },
            onUpdateRelay = { viewModel.updateRelayUrl(it) },
            onPublishManifest = { viewModel.publishManifest() },
            onUpdateIacaPem = { viewModel.updateTrustedIacaPem(it) },
            onCopyShareLink = {
                clipboard.setText(AnnotatedString(viewModel.buildShareLink()))
            },
        )
        return
    }

    // Route 2: Active Thread Detail Screen
    val activeThread = state.activeThread
    if (activeThread != null) {
        BackHandler { viewModel.closeThread() }
        ThreadDetailScreen(
            activity = activity,
            thread = activeThread,
            inboxById = state.inboxById,
            buckets = state.buckets,
            appOrigin = state.appOrigin,
            isLoading = state.isLoading,
            snackbarHostState = snackbarHostState,
            onBack = { viewModel.closeThread() },
            onRefresh = { viewModel.refreshInbox() },
            onSendText = { text -> viewModel.sendTextToPeer(activeThread.peer.peerId, text) },
            onSendFile = { uri, storageId -> viewModel.sendFileToPeer(activeThread.peer.peerId, uri, storageId) },
            onSaveAttachment = viewModel::saveAttachment,
            onAck = { viewModel.ackEnvelope(it) },
            onSendOid4vpRequest = { docType, ns, claims, origin, basis ->
                viewModel.sendOid4vpRequestToPeer(activeThread.peer.peerId, docType, ns, claims, origin, basis)
            },
            onPresentOsWalletOid4vp = { reqId, senderDid, reqJson ->
                viewModel.presentAndRespondOid4vp(context, reqId, senderDid, reqJson)
            },
            onSendSelectiveDisclosure = { reqId, sourceLabel, docKind, claims ->
                viewModel.sendSelectiveDisclosure(activeThread.peer.peerId, reqId, sourceLabel, docKind, claims)
            },
            onVerifyOid4vp = { envId, senderDid, respJson ->
                viewModel.verifyOid4vpResponse(envId, senderDid, respJson)
            },
            onOpenProcedure = onOpenProcedure,
        )
        return
    }

    // Route 3: Workspace tabs
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = when (selectedTab) {
                            GUIDE_TAB -> "AI"
                            WALLET_TAB -> "ウォレット"
                            else -> "soraneSend"
                        },
                        fontWeight = FontWeight.Bold,
                    )
                },
                actions = {
                    if (selectedTab == CHATS_TAB) {
                        IconButton(onClick = { showChatSearch = !showChatSearch }) {
                            Icon(Icons.Default.Search, contentDescription = "検索")
                        }
                        IconButton(onClick = { viewModel.refreshInbox() }) {
                            Icon(Icons.Default.Refresh, contentDescription = "受信箱を更新")
                        }
                    } else if (selectedTab == WALLET_TAB) {
                        TextButton(onClick = { triggerWalletScan = true }) {
                            Icon(Icons.Default.Add, contentDescription = null)
                            Spacer(Modifier.width(4.dp))
                            Text("追加")
                        }
                    }
                    IconButton(onClick = { showSettings = true }) {
                        Icon(Icons.Default.Settings, contentDescription = "設定")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        floatingActionButton = {
            if (selectedTab == CHATS_TAB) {
                ExtendedFloatingActionButton(
                    onClick = { showNewChatDialog = true },
                    icon = { Icon(Icons.Default.Add, contentDescription = null) },
                    text = { Text("新規トーク") },
                )
            }
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == CHATS_TAB,
                    onClick = { selectedTab = CHATS_TAB },
                    icon = {
                        BadgedBox(
                            badge = {
                                if (state.totalUnreadCount > 0) {
                                    Badge { Text(state.totalUnreadCount.toString()) }
                                }
                            },
                        ) {
                            Icon(Icons.AutoMirrored.Filled.Chat, contentDescription = null)
                        }
                    },
                    label = { Text("トーク") },
                )
                NavigationBarItem(
                    selected = selectedTab == GUIDE_TAB,
                    onClick = { selectedTab = GUIDE_TAB },
                    icon = { Icon(Icons.Default.AutoAwesome, contentDescription = null) },
                    label = { Text("AI") },
                )
                NavigationBarItem(
                    selected = selectedTab == WALLET_TAB,
                    onClick = {
                        selectedTab = WALLET_TAB
                        viewModel.refreshWalletIndex()
                    },
                    icon = { Icon(Icons.Default.AccountBalanceWallet, contentDescription = null) },
                    label = { Text("ウォレット") },
                )
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding),
        ) {
            if (state.isLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            when (selectedTab) {
                CHATS_TAB -> ChatsTab(
                    threads = state.threads,
                    tofuEntries = state.tofuEntries,
                    showSearchBar = showChatSearch,
                    onRefresh = { viewModel.refreshInbox() },
                    onOpenThread = { viewModel.openThread(it) },
                    onCreateThread = { target, label -> viewModel.openOrCreateThread(target, label) },
                    openNewChatDialog = showNewChatDialog,
                    onDismissNewChatDialog = { showNewChatDialog = false },
                )
                GUIDE_TAB -> LocalGuideTab()
                WALLET_TAB -> WalletTab(
                    activity = activity,
                    storedSummaries = state.storedCardSummaries,
                    hasVaultFile = state.hasWalletVaultFile,
                    threads = state.threads,
                    onRefreshIndex = { viewModel.refreshWalletIndex() },
                    onOpenThread = viewModel::openThread,
                    onNavigateToChatsForDisclosure = { selectedTab = CHATS_TAB },
                    externalScanTrigger = triggerWalletScan,
                    onConsumeExternalScanTrigger = { triggerWalletScan = false },
                )
            }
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
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text("S3 ストレージ設定") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                state.buckets?.buckets?.filter { it.active }?.forEach { profile ->
                    Text("${profile.label} · ${profile.maxFileBytes / 1_000_000_000} GB")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            enabled = !state.isLoading && state.buckets?.defaultId != profile.id,
                            onClick = { viewModel.setDefaultStorageBucket(profile.id) },
                        ) { Text("デフォルトに設定") }
                        OutlinedButton(
                            enabled = !state.isLoading,
                            onClick = { viewModel.disableStorageBucket(profile.id) },
                        ) { Text("無効化") }
                    }
                }
                if (state.buckets?.defaultId != null) {
                    OutlinedButton(
                        enabled = !state.isLoading,
                        onClick = { viewModel.setDefaultStorageBucket(null) },
                    ) { Text("デフォルトを解除") }
                }
                OutlinedTextField(label, { label = it }, label = { Text("表示名") })
                OutlinedTextField(endpoint, { endpoint = it }, label = { Text("HTTPS endpoint") })
                OutlinedTextField(bucket, { bucket = it }, label = { Text("Bucket name") })
                OutlinedTextField(region, { region = it }, label = { Text("Region") })
                OutlinedTextField(accessKey, { accessKey = it }, label = { Text("Access key") })
                OutlinedTextField(
                    secretKey,
                    { secretKey = it },
                    label = { Text("Secret access key") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                )
                FilterChip(
                    selected = pathStyle,
                    onClick = { pathStyle = !pathStyle },
                    label = { Text("Path-style 署名を使用") },
                )
                Button(
                    enabled = !state.isLoading && listOf(label, endpoint, bucket, region, accessKey, secretKey).all { it.isNotBlank() },
                    onClick = {
                        viewModel.addStorageBucket(
                            StorageBucketRegistration(label, endpoint, bucket, region, pathStyle, accessKey, secretKey),
                        )
                        accessKey = ""
                        secretKey = ""
                    },
                ) { Text("登録") }
            }
        },
        confirmButton = { OutlinedButton(onClick = onClose) { Text("閉じる") } },
    )
}
