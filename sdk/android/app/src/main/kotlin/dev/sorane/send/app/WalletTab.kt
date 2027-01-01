// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Contactless
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.withResumed
import dev.sorane.send.android.CardSubstituteDeviceSupport
import dev.sorane.send.android.PasskeyPortraitStore
import dev.sorane.send.android.PhysicalCardImportPolicy
import dev.sorane.send.android.PhysicalCardKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch

/**
 * Certificate / Wallet view: shows imported identity documents as stylized card faces without
 * exposing any cryptographic keys, DIDs, or KeyHashes.
 */
@Composable
fun WalletTab(
    activity: ComponentActivity,
    storedSummaries: List<PasskeyPortraitStore.StoredCardSummary>,
    hasVaultFile: Boolean,
    threads: List<ConversationThread>,
    onRefreshIndex: () -> Unit,
    onOpenThread: (String) -> Unit,
    onNavigateToChatsForDisclosure: () -> Unit,
    externalScanTrigger: Boolean,
    onConsumeExternalScanTrigger: () -> Unit,
) {
    val store = remember(activity) { PasskeyPortraitStore(activity) }
    val deviceSupport = remember(activity) { PhysicalCardImportPolicy.detectAndroidDeviceSupport(activity) }
    val scope = rememberCoroutineScope()

    var unlockedCards by remember { mutableStateOf<PasskeyPortraitStore.SavedCards?>(null) }
    var activeCardKind by remember { mutableStateOf<PhysicalCardKind?>(null) }
    var cardBackSide by remember { mutableStateOf(false) }
    var myNumberRevealed by remember { mutableStateOf(false) }
    var scanOpen by remember { mutableStateOf(false) }
    var showAndroidMyNumber by rememberSaveable { mutableStateOf(false) }
    var rescanKind by remember { mutableStateOf<PhysicalCardKind?>(null) }
    var pendingDeleteKind by remember { mutableStateOf<PhysicalCardKind?>(null) }
    var busy by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }

    if (externalScanTrigger) {
        scanOpen = true
        onConsumeExternalScanTrigger()
    }

    // Automatically clear decrypted card data from memory whenever the activity pauses.
    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE) {
                unlockedCards = null
                activeCardKind = null
                cardBackSide = false
                myNumberRevealed = false
            }
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer) }
    }

    fun unlockAndOpen(targetKind: PhysicalCardKind?) {
        busy = true
        notice = null
        scope.launch {
            try {
                val loaded = store.loadCards(activity)
                activity.lifecycle.withResumed {
                    unlockedCards = loaded
                    onRefreshIndex()
                    if (targetKind != null && loaded.profiles.containsKey(targetKind)) {
                        activeCardKind = targetKind
                        cardBackSide = false
                        myNumberRevealed = false
                    } else if (loaded.profiles.isEmpty() && !loaded.hasUnreadablePassport) {
                        notice = "保存済みの証明書はありません。"
                    }
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                notice = portraitOperationMessage(error, "復号")
            } finally {
                busy = false
            }
        }
    }

    val isUnlocked = unlockedCards != null
    val hasUnreadablePassport = unlockedCards?.hasUnreadablePassport == true
    val displayedKinds: List<PhysicalCardKind> = when {
        unlockedCards != null -> unlockedCards!!.profiles.keys.toList()
        storedSummaries.isNotEmpty() -> storedSummaries.map { it.kind }
        else -> emptyList()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        if (busy) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }

        // OS Wallet Integration Status Banner
        Card(
            onClick = { showAndroidMyNumber = true },
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier.padding(14.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Default.CheckCircle,
                    contentDescription = null,
                    tint = if (deviceSupport == CardSubstituteDeviceSupport.MAY_BE_SUPPORTED) {
                        SoraneVerifiedGreen
                    } else {
                        MaterialTheme.colorScheme.primary
                    },
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Android マイナンバーカード連携",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = if (deviceSupport == CardSubstituteDeviceSupport.MAY_BE_SUPPORTED) {
                            "属性証明にはOS標準のカード代替電磁的記録を利用できます。タップして内容と提示依頼を確認できます。"
                        } else {
                            "カード代替電磁的記録の非対応端末です。ローカルPasskey保護で管理できます。タップして提示依頼を確認できます。"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Icon(Icons.Default.ChevronRight, contentDescription = null)
            }
        }

        // Lock status row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Icon(
                    imageVector = if (isUnlocked) Icons.Default.LockOpen else Icons.Default.Lock,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = if (isUnlocked) "Passkey 解除中（券面表示可）" else "ロック中（カードをタップしてPasskey解除）",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (isUnlocked) {
                TextButton(
                    onClick = {
                        unlockedCards = null
                        activeCardKind = null
                        cardBackSide = false
                        myNumberRevealed = false
                        notice = "ウォレットをロックしました。"
                    },
                ) {
                    Text("ロック")
                }
            }
        }

        notice?.let { msg ->
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.secondaryContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = msg,
                    modifier = Modifier.padding(12.dp),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        if (displayedKinds.isEmpty() && !hasUnreadablePassport) {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Contactless,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(44.dp),
                    )
                    Text(
                        text = if (hasVaultFile) "暗号化済み証明書があります" else "証明書がまだありません",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = if (hasVaultFile) {
                            "Passkey で認証すると、端末内に保護された証明書の券面イメージを表示します。"
                        } else {
                            "マイナンバーカード・運転免許証・電子旅券をNFCで読み取り、Passkey暗号化して安全に保管できます。"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (hasVaultFile) {
                        Button(enabled = !busy, onClick = { unlockAndOpen(null) }) {
                            Icon(Icons.Default.LockOpen, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Passkey でロック解除")
                        }
                    }
                    OutlinedButton(enabled = !busy, onClick = { scanOpen = true }) {
                        Icon(Icons.Default.Add, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("NFCで証明書を取り込む")
                    }
                }
            }
        } else if (displayedKinds.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                displayedKinds.forEach { kind ->
                    val summary = storedSummaries.find { it.kind == kind }
                    val profile = unlockedCards?.profiles?.get(kind)
                    IdentityCardFace(
                        kind = kind,
                        unlocked = isUnlocked,
                        profile = profile,
                        summary = summary,
                        expanded = false,
                        onClick = {
                            if (isUnlocked) {
                                activeCardKind = kind
                                cardBackSide = false
                                myNumberRevealed = false
                            } else {
                                unlockAndOpen(kind)
                            }
                        },
                    )
                }
            }
        }

        if (hasUnreadablePassport) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    "保存した電子旅券のデータを読み出せません。NFCで読み直すか、旅券の控えを削除できます。",
                    style = MaterialTheme.typography.bodySmall,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = !busy,
                        onClick = {
                            rescanKind = PhysicalCardKind.PASSPORT
                            scanOpen = true
                        },
                    ) { Text("旅券を再読取") }
                    TextButton(
                        enabled = !busy,
                        onClick = { pendingDeleteKind = PhysicalCardKind.PASSPORT },
                    ) { Text("旅券の控えを削除") }
                }
            }
        }

        // Privacy reassurance footer (no keys exposed)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier.padding(12.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Default.Shield,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = "証明書データは端末内のPasskey暗号化領域にのみ保存され、サーバーには送信されません。暗号鍵・DIDなどの技術情報は設定画面に分離されています。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(16.dp))
    }

    // Secure Card Detail Dialog (FLAG_SECURE enforced)
    val detailKind = activeCardKind
    val detailProfile = detailKind?.let { unlockedCards?.profiles?.get(it) }
    if (detailKind != null && detailProfile != null) {
        AlertDialog(
            onDismissRequest = {
                activeCardKind = null
                cardBackSide = false
                myNumberRevealed = false
            },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(detailKind.displayName(), style = MaterialTheme.typography.titleMedium)
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = SoraneVerifiedGreen.copy(alpha = 0.14f),
                    ) {
                        Text(
                            text = "画面保護中",
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = SoraneVerifiedGreen,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    if (detailKind == PhysicalCardKind.MY_NUMBER_CARD) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = !cardBackSide,
                                onClick = { cardBackSide = false },
                                label = { Text("表面（基本情報）") },
                            )
                            FilterChip(
                                selected = cardBackSide,
                                onClick = { cardBackSide = true },
                                label = { Text("裏面（個人番号）") },
                            )
                        }
                    }

                    IdentityCardFace(
                        kind = detailKind,
                        unlocked = true,
                        profile = detailProfile,
                        expanded = true,
                        showBack = cardBackSide,
                        individualNumberRevealed = myNumberRevealed,
                        onToggleRevealIndividualNumber = { myNumberRevealed = !myNumberRevealed },
                    )

                    Text(
                        text = "NFCチップ読取データの端末内暗号化控えです（公的券面ではありません）。バックグラウンド移行時に自動でロックされます。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    Button(
                        onClick = {
                            activeCardKind = null
                            cardBackSide = false
                            myNumberRevealed = false
                            onNavigateToChatsForDisclosure()
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("トークで選択的開示する")
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = {
                                activeCardKind = null
                                rescanKind = detailKind
                                scanOpen = true
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("NFC再読取")
                        }
                        OutlinedButton(
                            onClick = {
                                activeCardKind = null
                                pendingDeleteKind = detailKind
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Default.DeleteOutline, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("削除")
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        activeCardKind = null
                        cardBackSide = false
                        myNumberRevealed = false
                    },
                ) { Text("閉じる") }
            },
        )
    }

    // Delete confirmation dialog
    pendingDeleteKind?.let { kindToDelete ->
        AlertDialog(
            onDismissRequest = { pendingDeleteKind = null },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("${kindToDelete.displayName()} を削除") },
            text = { Text("端末内ウォレットに保存されている ${kindToDelete.displayName()} の暗号化データを削除しますか？") },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingDeleteKind = null
                        unlockedCards = null
                        busy = true
                        notice = null
                        scope.launch {
                            try {
                                store.delete(activity, kindToDelete)
                                onRefreshIndex()
                                notice = "${kindToDelete.displayName()} を削除しました。"
                            } catch (error: CancellationException) {
                                throw error
                            } catch (error: Exception) {
                                notice = portraitOperationMessage(error, "削除")
                            } finally {
                                busy = false
                            }
                        }
                    },
                ) { Text("削除する") }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteKind = null }) { Text("キャンセル") }
            },
        )
    }

    if (showAndroidMyNumber) {
        AndroidMyNumberWalletDialog(
            activity = activity,
            deviceSupport = deviceSupport,
            threads = threads,
            onDismiss = { showAndroidMyNumber = false },
            onOpenThread = { peerId ->
                showAndroidMyNumber = false
                onOpenThread(peerId)
            },
        )
    }

    // NFC Scan Dialog
    if (scanOpen) {
        PhysicalCardDialog(
            activity = activity,
            initialKind = rescanKind ?: PhysicalCardKind.MY_NUMBER_CARD,
            onDismiss = {
                scanOpen = false
                rescanKind = null
            },
            onSavePassport = { passport ->
                scanOpen = false
                rescanKind = null
                busy = true
                notice = null
                scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        store.savePassport(activity, passport)
                        unlockedCards = null
                        onRefreshIndex()
                        notice = "電子旅券データをPasskey暗号化して保存しました。"
                    } catch (error: CancellationException) {
                        throw error
                    } catch (error: Exception) {
                        notice = portraitOperationMessage(error, "保存", "電子旅券データ")
                    } finally {
                        busy = false
                    }
                }
            },
            onSaveCard = { cardData ->
                scanOpen = false
                rescanKind = null
                busy = true
                notice = null
                scope.launch {
                    try {
                        store.saveCard(
                            activity = activity,
                            cardData = cardData,
                        )
                        unlockedCards = null
                        onRefreshIndex()
                        notice = "${cardData.kind.displayName()} をPasskey暗号化してウォレットに追加しました。"
                    } catch (error: CancellationException) {
                        throw error
                    } catch (error: Exception) {
                        notice = portraitOperationMessage(error, "保存")
                    } finally {
                        busy = false
                    }
                }
            },
            onMikakiLinkLaunched = { checkedGroups ->
                scanOpen = false
                rescanKind = null
                val groupsLabel = checkedGroups.joinToString(", ") { "DG$it" }
                notice = "Mikaki での検証（$groupsLabel）が完了し、ブラウザの確認画面を開きました。連携状態は Mikaki（/identity）で確認できます。"
            },
        )
    }
}
