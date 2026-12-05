// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel

internal data class GuideTurn(val question: String, val articles: List<GuideArticle>)

internal class LocalGuideViewModel : ViewModel() {
    var question by mutableStateOf("")
        private set

    var turns by mutableStateOf<List<GuideTurn>>(emptyList())
        private set

    fun updateQuestion(value: String) {
        question = value.take(LocalGuide.maxQuestionLength)
    }

    fun submit(value: String = question) {
        val input = value.take(LocalGuide.maxQuestionLength).trim()
        if (input.isEmpty()) return
        turns = (turns + GuideTurn(input, LocalGuide.search(input))).takeLast(30)
        question = ""
    }
}

@Composable
internal fun LocalGuideTab(model: LocalGuideViewModel = viewModel()) {
    val turns = model.turns
    val listState = rememberLazyListState()
    val keyboard = LocalSoftwareKeyboardController.current
    val submit: () -> Unit = {
        model.submit()
        keyboard?.hide()
    }

    LaunchedEffect(turns) {
        if (turns.isNotEmpty()) listState.scrollToItem(turns.size)
    }

    Column(
        modifier = Modifier.fillMaxSize().imePadding().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        LazyColumn(
            state = listState,
            modifier = Modifier.weight(1f).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("端末内ガイド", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "アプリの使い方を検索できます。入力はサーバーに送信されません。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (turns.isEmpty()) {
                items(LocalGuide.starterQuestions) { question ->
                    OutlinedButton(onClick = { model.submit(question) }) { Text(question) }
                }
            } else {
                items(turns) { turn ->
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
                                if (turn.articles.isEmpty()) {
                                    Text("該当するガイドが見つかりませんでした。「添付」「カード」「パスキー」などの言葉で検索してください。")
                                }
                                for (article in turn.articles) {
                                    Text(article.title, style = MaterialTheme.typography.titleSmall)
                                    Text(article.answer, style = MaterialTheme.typography.bodyMedium)
                                }
                            }
                        }
                    }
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
                label = { Text("使い方を質問") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search, autoCorrectEnabled = false),
                keyboardActions = KeyboardActions(onSearch = { submit() }),
            )
            Button(onClick = submit, enabled = model.question.isNotBlank()) { Text("検索") }
        }
    }
}
