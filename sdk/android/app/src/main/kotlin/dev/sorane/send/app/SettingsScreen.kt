// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeveloperMode
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PrivacyTip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

/**
 * Settings screen: separates everyday profile/sharing/storage preferences from cryptographic
 * internals (KeyHash, DID, App Origin, Relay URL, Trusted IACA PEM) inside a collapsed accordion.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    state: SendUiState,
    snackbarHostState: SnackbarHostState,
    onBack: () -> Unit,
    onOpenStorage: () -> Unit,
    onBindAlias: (String, String?) -> Unit,
    onUpdateRelay: (String) -> Unit,
    onPublishManifest: () -> Unit,
    onUpdateIacaPem: (String) -> Unit,
    onCopyShareLink: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    val uriHandler = LocalUriHandler.current

    var aliasInput by rememberSaveable(state.myAlias) { mutableStateOf(state.myAlias.orEmpty()) }
    var displayNameInput by rememberSaveable(state.myDisplayName) { mutableStateOf(state.myDisplayName) }
    var relayInput by remember(state.relayUrl) { mutableStateOf(state.relayUrl) }
    var iacaPemInput by remember(state.trustedIacaPem) { mutableStateOf(state.trustedIacaPem) }
    var devExpanded by rememberSaveable { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("設定") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "戻る")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // Profile & Share Card (no keys exposed!)
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    PeerAvatar(name = state.myDisplayName.ifBlank { "S" }, trustLevel = "verified", sizeDp = 48)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = state.myDisplayName.ifBlank { "Sorane ユーザー" },
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = state.myAlias?.let { "@$it" } ?: "エイリアス未登録",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    OutlinedButton(onClick = onCopyShareLink) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null)
                        Spacer(Modifier.width(6.dp))
                        Text("共有")
                    }
                }
            }

            // Alias & Display Name Registration
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("エイリアス・連絡先公開", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = aliasInput,
                        onValueChange = { aliasInput = it },
                        label = { Text("エイリアス（例: alice）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = displayNameInput,
                        onValueChange = { displayNameInput = it },
                        label = { Text("表示名（任意）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = { onBindAlias(aliasInput, displayNameInput) },
                        enabled = aliasInput.isNotBlank() && !state.isLoading,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("エイリアスを登録")
                    }
                }
            }

            // Storage & Privacy
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !state.isLoading, onClick = onOpenStorage)
                            .padding(16.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Default.Cloud, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Column(modifier = Modifier.weight(1f)) {
                            Text("添付ファイル用 S3 ストレージ", style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = state.buckets?.buckets?.count { it.active }?.let { "登録済みバケット: ${it}件" }
                                    ?: "デフォルトリレー（カスタムS3を設定可能）",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { uriHandler.openUri("https://send.sorane.dev/android/privacy/") }
                            .padding(16.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Default.PrivacyTip, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Column(modifier = Modifier.weight(1f)) {
                            Text("プライバシーポリシー", style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = "send.sorane.dev/android/privacy/",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            // Collapsed Developer / Cryptographic Details Accordion
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { devExpanded = !devExpanded }
                            .padding(16.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Default.DeveloperMode, contentDescription = null)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "開発者・暗号詳細（通常は不要）",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = "DID / KeyHash / Relay / Trusted IACA Root PEM",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Icon(
                            imageVector = if (devExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                            contentDescription = null,
                        )
                    }

                    AnimatedVisibility(visible = devExpanded) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            HorizontalDivider()

                            Text("鍵情報 (ES256 + X-Wing)", style = MaterialTheme.typography.labelLarge)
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
                                    text = "App Origin: ${state.appOrigin}",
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
                                text = "DID: ${state.did.take(44)}...",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                            Text(
                                text = "Manifest seq: ${state.manifestSeq}",
                                style = MaterialTheme.typography.labelMedium,
                            )

                            HorizontalDivider()

                            OutlinedTextField(
                                value = relayInput,
                                onValueChange = { relayInput = it },
                                label = { Text("Relay URL") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                OutlinedButton(
                                    onClick = { onUpdateRelay(relayInput) },
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("Relay保存")
                                }
                                Button(
                                    onClick = onPublishManifest,
                                    enabled = !state.isLoading,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("マニフェスト公開")
                                }
                            }

                            HorizontalDivider()

                            Text("Trusted IACA Root PEM (Multipaz / Test)", style = MaterialTheme.typography.labelLarge)
                            OutlinedTextField(
                                value = iacaPemInput,
                                onValueChange = { iacaPemInput = it },
                                label = { Text("-----BEGIN CERTIFICATE----- ...") },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(110.dp),
                            )
                            OutlinedButton(
                                onClick = { onUpdateIacaPem(iacaPemInput) },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("IACA Root PEM を保存")
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(12.dp))
        }
    }
}
