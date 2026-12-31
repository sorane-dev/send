// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.sorane.send.OpenProcedurePortal
import dev.sorane.send.PortalConciergeReply
import dev.sorane.send.PortalEligibilityStatus
import dev.sorane.send.PortalProcedureEntry
import dev.sorane.send.PortalProcedureEvaluation
import dev.sorane.send.PortalTriageQuestion
import dev.sorane.send.ProcedurePortalClient
import dev.sorane.send.ProcedurePortalLink
import dev.sorane.send.ResolvedPortalProcedure
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient

class PortalSession : ViewModel() {
    val client = ProcedurePortalClient(
        httpClient = if (BuildConfig.DEBUG) debugPortalTransport() else OkHttpClient(),
    )
    var link by mutableStateOf<ProcedurePortalLink?>(null)
        private set
    var portal by mutableStateOf<OpenProcedurePortal?>(null)
    val triageAnswers = mutableStateMapOf<String, JsonElement>()
    var query by mutableStateOf("")
    var reply by mutableStateOf<PortalConciergeReply?>(null)
    var selectedProcedure by mutableStateOf<ResolvedPortalProcedure?>(null)
    var error by mutableStateOf<String?>(null)

    fun reset(newLink: ProcedurePortalLink?) {
        link = newLink
        portal = null
        triageAnswers.clear()
        query = ""
        reply = null
        selectedProcedure = null
        error = null
    }
}

private fun debugPortalTransport(): OkHttpClient {
    val localRelay = BuildConfig.RELAY_URL.toHttpUrl()
    return OkHttpClient.Builder().addInterceptor { chain ->
        val request = chain.request()
        val host = request.url.host
        if (host == "send.sorane.dev" && request.url.encodedPath.startsWith("/api/delivery/v1/")) {
            val local = request.url.newBuilder()
                .scheme(localRelay.scheme)
                .host(localRelay.host)
                .port(localRelay.port)
                .build()
            chain.proceed(request.newBuilder().url(local).build())
        } else {
            chain.proceed(request)
        }
    }.build()
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ProcedurePortalScreen(
    activity: ComponentActivity,
    link: ProcedurePortalLink,
    session: PortalSession,
    onClose: () -> Unit,
) {
    val selected = session.selectedProcedure
    if (selected != null) {
        val procedureSession: ProcedureSession = viewModel(key = "portal-proc-${selected.entry.procedureId}")
        OnlineProcedureScreen(
            activity = activity,
            id = selected.entry.procedureId,
            session = procedureSession,
            preloadedForm = selected.form,
            delegatedDepartmentName = if (selected.target.delegated) selected.target.departmentName else null,
            onClose = {
                procedureSession.reset(null)
                session.selectedProcedure = null
            },
        )
        return
    }

    val scope = rememberCoroutineScope()
    var attempt by remember(link) { mutableStateOf(0) }
    var loading by remember(link) { mutableStateOf(true) }
    var busy by remember(link) { mutableStateOf(false) }
    val scroll = rememberScrollState()

    LaunchedEffect(link, attempt) {
        if (session.link != link) session.reset(link)
        if (session.portal == null) {
            loading = true
            session.error = null
            try {
                val loaded = when (link) {
                    is ProcedurePortalLink.OnlinePortal -> session.client.open(link.id)
                    is ProcedurePortalLink.SitePointer -> session.client.openFromSite(
                        siteOrigin = link.siteOrigin,
                        ownerKeyHash = link.ownerKeyHash,
                    ).portal
                }
                session.portal = loaded
                session.reply = loaded.runConciergeTurn("", session.triageAnswers)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                session.error = "手続きポータルを開けませんでした。リンクと接続を確認してください。"
            } finally {
                loading = false
            }
        } else {
            loading = false
        }
    }

    BackHandler { onClose() }
    val portal = session.portal
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(portal?.title ?: "手続き窓口") },
                navigationIcon = { TextButton(onClick = onClose) { Text("閉じる") } },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .padding(padding)
                .verticalScroll(scroll)
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (loading || busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            session.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }

            if (portal == null) {
                if (!loading) {
                    OutlinedButton(onClick = { attempt++ }) { Text("開き直す") }
                }
                return@Column
            }

            Text(
                "主催者: ${portal.organizerName}（確認コード ${portal.organizerCode}）",
                style = MaterialTheme.typography.labelLarge,
            )
            Text(portal.welcomeMessage, style = MaterialTheme.typography.bodyLarge)

            if (portal.quickPrompts.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    for (prompt in portal.quickPrompts) {
                        FilterChip(
                            selected = session.query == prompt,
                            onClick = {
                                session.query = prompt
                                session.reply = portal.runConciergeTurn(prompt, session.triageAnswers)
                            },
                            label = { Text(prompt) },
                        )
                    }
                }
            }

            OutlinedTextField(
                value = session.query,
                onValueChange = { session.query = it.take(400) },
                label = { Text("ご相談や手続き内容を入力") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            Button(
                enabled = !busy,
                onClick = {
                    session.reply = portal.runConciergeTurn(session.query, session.triageAnswers)
                },
            ) {
                Text("この窓口で調べる")
            }

            val reply = session.reply ?: return@Column
            val fallback = reply.fallbackGuidance
            if (reply.outOfScope && fallback != null) {
                ElevatedCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("対象外のご相談", style = MaterialTheme.typography.titleMedium)
                        Text(fallback.outOfScopeMessage)
                        fallback.contactLabel?.let { label ->
                            Text("代表窓口: $label", style = MaterialTheme.typography.bodySmall)
                        }
                        fallback.contactPhone?.let { phone ->
                            Text("電話: $phone", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                return@Column
            }

            for (faq in reply.faqHits) {
                ElevatedCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(faq.question, style = MaterialTheme.typography.titleSmall)
                        Text(faq.answer, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }

            for (question in reply.nextQuestions) {
                TriageQuestionCard(
                    question = question,
                    currentAnswer = session.triageAnswers[question.id],
                    onSelect = { value ->
                        session.triageAnswers[question.id] = value
                        session.reply = portal.runConciergeTurn(session.query, session.triageAnswers)
                    },
                )
            }

            for (eval in reply.recommendations) {
                ProcedureRecommendationCard(
                    portal = portal,
                    evaluation = eval,
                    enabled = !busy,
                    onStart = { entry ->
                        busy = true
                        session.error = null
                        scope.launch {
                            try {
                                session.selectedProcedure = session.client.resolveProcedureForm(
                                    portal = portal,
                                    procedureId = entry.procedureId,
                                )
                            } catch (cancelled: CancellationException) {
                                throw cancelled
                            } catch (_: Exception) {
                                session.error = "手続きフォームの検証または取得に失敗しました。"
                            } finally {
                                busy = false
                            }
                        }
                    },
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TriageQuestionCard(
    question: PortalTriageQuestion,
    currentAnswer: JsonElement?,
    onSelect: (JsonElement) -> Unit,
) {
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(question.prompt, style = MaterialTheme.typography.titleSmall)
            val choices = if (question.type == "boolean") {
                listOf("はい" to JsonPrimitive(true), "いいえ" to JsonPrimitive(false))
            } else {
                question.options.map { it to JsonPrimitive(it) }
            }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                for ((label, value) in choices) {
                    FilterChip(
                        selected = currentAnswer == value,
                        onClick = { onSelect(value) },
                        label = { Text(label) },
                    )
                }
            }
        }
    }
}

@Composable
private fun ProcedureRecommendationCard(
    portal: OpenProcedurePortal,
    evaluation: PortalProcedureEvaluation,
    enabled: Boolean,
    onStart: (PortalProcedureEntry) -> Unit,
) {
    val proc = evaluation.procedure
    val delegatedDep = proc.departmentId?.let { depId ->
        portal.delegatedDepartments.find { it.departmentId == depId }
    }
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                if (evaluation.status == PortalEligibilityStatus.MATCHED) "おすすめの手続き" else "候補の手続き（条件確認中）",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary,
            )
            Text(proc.title, style = MaterialTheme.typography.titleMedium)
            if (delegatedDep != null) {
                Text(
                    "担当窓口（委任）: ${delegatedDep.departmentName}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
            Text(proc.summary, style = MaterialTheme.typography.bodyMedium)
            Text("該当理由: ${proc.matchReason}", style = MaterialTheme.typography.bodySmall)
            Button(enabled = enabled, onClick = { onStart(proc) }) {
                Text("この手続きを始める")
            }
        }
    }
}
