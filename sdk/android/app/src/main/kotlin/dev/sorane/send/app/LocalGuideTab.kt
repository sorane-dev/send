// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import com.google.mlkit.genai.common.FeatureStatus
import com.google.mlkit.genai.prompt.Generation
import dev.sorane.send.DEFAULT_GOVBOT_PACK_MANIFEST_URL
import dev.sorane.send.FileKnowledgePackStore
import dev.sorane.send.GOVBOT_PACK_ID
import dev.sorane.send.KnowledgePackClient
import dev.sorane.send.KnowledgePackFetchResult
import dev.sorane.send.KnowledgePackManifest
import dev.sorane.send.KnowledgePackSearchHit
import dev.sorane.send.PreparedKnowledgePack
import dev.sorane.send.buildKnowledgePackPrompt
import dev.sorane.send.prepareKnowledgePack
import dev.sorane.send.safeExternalHttpUrl
import dev.sorane.send.safeTelUri
import dev.sorane.send.searchKnowledgePack
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

internal enum class GuideScope(val label: String) {
    ALL("すべて"),
    SEND_GUIDE("使い方"),
    KNOWLEDGE_PACK("行政FAQ"),
}

internal data class GuideTurn(
    val id: Long = System.nanoTime(),
    val question: String,
    val articles: List<GuideArticle>,
    val packHits: List<KnowledgePackSearchHit> = emptyList(),
    val packManifest: KnowledgePackManifest? = null,
    val aiSummary: String? = null,
    val aiSummaryPending: Boolean = false,
)

internal class LocalGuideViewModel : ViewModel() {
    var question by mutableStateOf("")
        private set

    var turns by mutableStateOf<List<GuideTurn>>(emptyList())
        private set

    var scope by mutableStateOf(GuideScope.ALL)
        private set

    var preparedPack by mutableStateOf<PreparedKnowledgePack?>(null)
        private set

    var packBusy by mutableStateOf(false)
        private set

    var packStatus by mutableStateOf("未取得（オンライン時に「取得 / 更新」で保存できます）")
        private set

    private var store: FileKnowledgePackStore? = null
    private var loadAttempted = false
    private var nextTurnId = 1L

    fun attachStore(dir: File) {
        if (store == null) {
            store = FileKnowledgePackStore(dir)
        }
    }

    suspend fun loadSavedPackIfNeeded() {
        if (loadAttempted) return
        loadAttempted = true
        val activeStore = store ?: return
        val loaded = withContext(Dispatchers.IO) { activeStore.load(GOVBOT_PACK_ID) }
        if (loaded != null) {
            installPack(prepareKnowledgePack(loaded))
        }
    }

    fun installPack(pack: PreparedKnowledgePack?) {
        preparedPack = pack
        if (pack == null) {
            if (scope == GuideScope.KNOWLEDGE_PACK) scope = GuideScope.ALL
            packStatus = "未取得（オンライン時に「取得 / 更新」で保存できます）"
        } else {
            val m = pack.manifest
            val mb = (m.files.records.bytes + m.files.index.bytes).toDouble() / (1024.0 * 1024.0)
            packStatus = String.format(
                "保存済み：FAQ %,d件・窓口 %,d件（%s版 / 確認日 %s / %.1f MiB）",
                m.counts.faq,
                m.counts.contact,
                m.source.workbookDate,
                m.checkedAt.take(10),
                mb,
            )
        }
    }

    fun selectScope(next: GuideScope) {
        scope = if (next == GuideScope.KNOWLEDGE_PACK && preparedPack == null) {
            GuideScope.ALL
        } else {
            next
        }
    }

    suspend fun syncGovbotPack(
        client: KnowledgePackClient = KnowledgePackClient(),
        manifestUrl: String = DEFAULT_GOVBOT_PACK_MANIFEST_URL,
    ) {
        if (packBusy) return
        packBusy = true
        packStatus = "パックを取得・検証中…"
        try {
            val existingVersion = preparedPack?.manifest?.version
            when (val result = client.fetchVerified(manifestUrl, existingVersion = existingVersion)) {
                is KnowledgePackFetchResult.UpToDate -> {
                    val m = result.manifest
                    packStatus = "最新です（${m.source.workbookDate}版 / ${m.counts.total}件）"
                }
                is KnowledgePackFetchResult.Updated -> {
                    withContext(Dispatchers.IO) { store?.save(result.pack) }
                    installPack(prepareKnowledgePack(result.pack))
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (err: Exception) {
            packStatus = "取得に失敗しました: ${err.message ?: "通信または検証エラー"}"
        } finally {
            packBusy = false
        }
    }

    suspend fun deleteGovbotPack() {
        if (packBusy) return
        packBusy = true
        try {
            withContext(Dispatchers.IO) { store?.delete(GOVBOT_PACK_ID) }
            installPack(null)
            packStatus = "削除しました"
        } finally {
            packBusy = false
        }
    }

    fun updateQuestion(value: String) {
        question = value.take(LocalGuide.maxQuestionLength)
    }

    fun submit(value: String = question, markAiPending: Boolean = false): GuideTurn? {
        val input = value.take(LocalGuide.maxQuestionLength).trim()
        if (input.isEmpty()) return null
        val articles = if (scope == GuideScope.KNOWLEDGE_PACK) emptyList() else LocalGuide.search(input)
        val pack = preparedPack
        val packHits = if (pack != null && scope != GuideScope.SEND_GUIDE) {
            searchKnowledgePack(pack, input, limit = 3)
        } else {
            emptyList()
        }
        val turn = GuideTurn(
            id = nextTurnId++,
            question = input,
            articles = articles,
            packHits = packHits,
            packManifest = if (packHits.isNotEmpty()) pack?.manifest else null,
            aiSummaryPending = markAiPending && packHits.isNotEmpty(),
        )
        turns = (turns + turn).takeLast(30)
        question = ""
        return turn
    }

    fun updateAiSummary(turnId: Long, summary: String?, pending: Boolean = false) {
        turns = turns.map { turn ->
            if (turn.id == turnId) turn.copy(aiSummary = summary, aiSummaryPending = pending) else turn
        }
    }
}

private fun openSafeUrl(context: Context, raw: String?, isTel: Boolean = false) {
    val safe = if (isTel) safeTelUri(raw) else safeExternalHttpUrl(raw)
    if (safe == null) return
    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(safe)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    runCatching { context.startActivity(intent) }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun LocalGuideTab(model: LocalGuideViewModel = viewModel()) {
    val context = LocalContext.current
    val turns = model.turns
    val listState = rememberLazyListState()
    val keyboard = LocalSoftwareKeyboardController.current
    val coroutineScope = rememberCoroutineScope()

    val aiClient = remember { Generation.getClient() }
    var aiStatus by remember { mutableStateOf(FeatureStatus.UNAVAILABLE) }
    var aiDownloading by remember { mutableStateOf(false) }
    var packExpanded by remember { mutableStateOf(false) }

    DisposableEffect(aiClient) { onDispose { aiClient.close() } }
    LaunchedEffect(Unit) {
        model.attachStore(File(context.filesDir, "knowledge-packs"))
        model.loadSavedPackIfNeeded()
        try {
            aiStatus = aiClient.checkStatus()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            aiStatus = FeatureStatus.UNAVAILABLE
        }
    }

    val submit: (String?) -> Unit = { overrideText ->
        val aiReady = aiStatus == FeatureStatus.AVAILABLE
        val turn = if (overrideText != null) {
            model.submit(overrideText, markAiPending = aiReady)
        } else {
            model.submit(markAiPending = aiReady)
        }
        keyboard?.hide()
        if (turn != null && aiReady && turn.packHits.isNotEmpty() && turn.packManifest != null) {
            coroutineScope.launch {
                try {
                    val prompt = buildKnowledgePackPrompt(turn.question, turn.packManifest, turn.packHits)
                    val summary = StringBuilder()
                    aiClient.generateContentStream(prompt).collect { chunk ->
                        val delta = chunk.candidates.firstOrNull()?.text.orEmpty()
                        if (delta.isNotEmpty()) {
                            summary.append(delta)
                            model.updateAiSummary(turn.id, summary.toString(), pending = true)
                        }
                    }
                    model.updateAiSummary(turn.id, summary.toString().trim().ifEmpty { null })
                } catch (cancelled: CancellationException) {
                    model.updateAiSummary(turn.id, null)
                    throw cancelled
                } catch (_: Exception) {
                    model.updateAiSummary(turn.id, null)
                }
            }
        }
    }

    LaunchedEffect(turns.lastOrNull()?.id) {
        if (turns.isNotEmpty()) listState.scrollToItem(turns.size)
    }

    Column(
        modifier = Modifier.fillMaxSize().imePadding().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        LazyColumn(
            state = listState,
            modifier = Modifier.weight(1f).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("端末内ガイド", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "アプリの使い方や行政FAQ（取得時）を端末内で検索できます。質問はサーバーに送信されません。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (model.preparedPack != null) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            GuideScope.entries.forEach { option ->
                                FilterChip(
                                    selected = model.scope == option,
                                    onClick = { model.selectScope(option) },
                                    label = { Text(option.label) },
                                )
                            }
                        }
                    }
                    OutlinedCard(Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().clickable { packExpanded = !packExpanded },
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    model.preparedPack?.let {
                                        "行政FAQパック (${it.manifest.source.workbookDate}版 / ${it.manifest.counts.total}件)"
                                    } ?: "行政FAQ オフラインパック (Govbot — 未取得)",
                                    style = MaterialTheme.typography.labelLarge,
                                )
                                Text(if (packExpanded) "閉じる" else "管理", style = MaterialTheme.typography.labelMedium)
                            }
                            if (packExpanded) {
                                Text(
                                    "取得・更新時のみ faq.sorane.dev に通信し、SHA-256 検証のうえ端末内へ保存します。",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(model.packStatus, style = MaterialTheme.typography.bodySmall)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(
                                        enabled = !model.packBusy,
                                        onClick = { coroutineScope.launch { model.syncGovbotPack() } },
                                    ) { Text("取得 / 更新") }
                                    if (model.preparedPack != null) {
                                        OutlinedButton(
                                            enabled = !model.packBusy,
                                            onClick = { coroutineScope.launch { model.deleteGovbotPack() } },
                                        ) { Text("削除") }
                                    }
                                    if (aiStatus == FeatureStatus.DOWNLOADABLE) {
                                        TextButton(
                                            enabled = !aiDownloading,
                                            onClick = {
                                                aiDownloading = true
                                                coroutineScope.launch {
                                                    try {
                                                        aiClient.download().collect()
                                                        aiStatus = aiClient.checkStatus()
                                                    } catch (cancelled: CancellationException) {
                                                        throw cancelled
                                                    } catch (_: Exception) {
                                                        aiStatus = FeatureStatus.DOWNLOADABLE
                                                    } finally {
                                                        aiDownloading = false
                                                    }
                                                }
                                            },
                                        ) { Text(if (aiDownloading) "準備中…" else "端末内AIを準備") }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (turns.isEmpty()) {
                items(LocalGuide.starterQuestions) { starter ->
                    OutlinedButton(onClick = { submit(starter) }) { Text(starter) }
                }
            } else {
                items(turns, key = { it.id }) { turn ->
                    GuideTurnCard(turn = turn, onOpenUrl = { url, isTel -> openSafeUrl(context, url, isTel) })
                }
            }
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = model.question,
                onValueChange = model::updateQuestion,
                modifier = Modifier.weight(1f),
                label = { Text(if (model.preparedPack != null) "使い方・行政FAQを質問" else "使い方を質問") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search, autoCorrectEnabled = false),
                keyboardActions = KeyboardActions(onSearch = { submit(null) }),
            )
            Button(onClick = { submit(null) }, enabled = model.question.isNotBlank()) { Text("検索") }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GuideTurnCard(
    turn: GuideTurn,
    onOpenUrl: (String, Boolean) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            turn.question,
            modifier = Modifier.align(Alignment.End),
            style = MaterialTheme.typography.titleSmall,
        )
        ElevatedCard(Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (turn.articles.isEmpty() && turn.packHits.isEmpty()) {
                    Text("該当するガイドが見つかりませんでした。「添付」「カード」「パスキー」や制度名で検索してください。")
                }
                if (turn.aiSummaryPending) {
                    Text(
                        "端末内AIで要点を整理中…",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (!turn.aiSummary.isNullOrBlank()) {
                    Text("端末内AI要約（参考）", style = MaterialTheme.typography.labelSmall)
                    Text(turn.aiSummary, style = MaterialTheme.typography.bodyMedium)
                }
                for (article in turn.articles) {
                    Text(article.title, style = MaterialTheme.typography.titleSmall)
                    Text(article.answer, style = MaterialTheme.typography.bodyMedium)
                }
                turn.packHits.forEachIndexed { idx, hit ->
                    val r = hit.record
                    var expanded by remember(turn.id, r.id) { mutableStateOf(false) }
                    OutlinedCard(Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                "[${idx + 1}] ${r.question}",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                if (r.kind == "contact") "相談窓口" else listOfNotNull(r.topic, r.agency).joinToString(" · "),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            if (r.answerStatus == "official-referral" && r.answerReferralUrl != null) {
                                TextButton(onClick = { onOpenUrl(r.answerReferralUrl!!, false) }) {
                                    Text("※ 公式案内をご確認ください")
                                }
                            }
                            Text(
                                if (expanded || r.answer.length <= 180) r.answer else "${r.answer.take(179)}…",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            if (r.answer.length > 180) {
                                TextButton(onClick = { expanded = !expanded }) {
                                    Text(if (expanded) "閉じる" else "原文を表示")
                                }
                            }
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                TextButton(onClick = { onOpenUrl(r.pageUrl, false) }) { Text("詳細ページ") }
                                r.agencyUrl?.let { agencyUrl ->
                                    TextButton(onClick = { onOpenUrl(agencyUrl, false) }) {
                                        Text("${r.agency ?: "所管機関"}の公式案内")
                                    }
                                }
                                r.links?.take(2)?.forEach { link ->
                                    TextButton(onClick = { onOpenUrl(link.url, false) }) { Text(link.label) }
                                }
                                r.contact?.channels?.forEach { ch ->
                                    if (ch.kind == "phone" && ch.number != null) {
                                        TextButton(onClick = { onOpenUrl(ch.number!!, true) }) {
                                            Text("☎ ${ch.label}")
                                        }
                                    } else if (ch.url != null) {
                                        TextButton(onClick = { onOpenUrl(ch.url!!, false) }) { Text(ch.label) }
                                    }
                                }
                            }
                            r.contact?.hours?.let { hours ->
                                Text(
                                    "受付: $hours",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
                turn.packManifest?.let { m ->
                    val role = if (m.source.role == "distribution") "（配布元）" else ""
                    Text(
                        "出典: ${m.source.publisher} Govbot$role · ${m.source.workbookDate}版 · 確認日 ${m.checkedAt.take(10)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}
