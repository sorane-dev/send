// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.content.Intent
import android.graphics.Bitmap
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import dev.sorane.send.android.PhysicalCardData
import dev.sorane.send.android.PhysicalCardKind
import dev.sorane.send.android.PhysicalCardReadException
import dev.sorane.send.android.PhysicalCardReadException.Reason
import dev.sorane.send.android.PhysicalCardReader
import dev.sorane.send.android.PasskeyPortraitStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

@Composable
internal fun PhysicalCardPanel(activity: ComponentActivity) {
    val store = remember(activity) { PasskeyPortraitStore(activity) }
    val scope = rememberCoroutineScope()
    var open by remember { mutableStateOf(false) }
    var savedOpen by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    Button(onClick = { open = true }, enabled = !saving, modifier = Modifier.fillMaxWidth()) {
        Text("ICカード・パスポートを読む")
    }
    TextButton(onClick = { savedOpen = true }, enabled = !saving) { Text("保存したIC書類データ") }
    if (saving) Text("パスキーで書類データを保護しています。")
    notice?.let { Text(it) }
    if (open) PhysicalCardDialog(
        activity = activity,
        onDismiss = { open = false },
        onSavePassport = { passport ->
            open = false
            saving = true
            notice = null
            // Snapshot the document before disposing the read dialog.
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    store.savePassport(activity, passport)
                    notice = "旅券データを暗号化して保存しました。"
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    notice = portraitOperationMessage(error, "保存", "旅券データ")
                } finally {
                    saving = false
                }
            }
        },
        onSave = { kind, portrait ->
            open = false
            saving = true
            notice = null
            scope.launch {
                try {
                    store.save(activity, kind, portrait)
                    notice = "顔写真を暗号化して保存しました。"
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    notice = portraitOperationMessage(error, "保存")
                } finally {
                    saving = false
                }
            }
        },
    )
    if (savedOpen) SavedPortraitDialog(activity, store) { savedOpen = false }
}

@Composable
private fun PhysicalCardDialog(
    activity: ComponentActivity,
    onDismiss: () -> Unit,
    onSave: (PhysicalCardKind, Bitmap) -> Unit,
    onSavePassport: (PhysicalCardData) -> Unit,
) {
    val reader = remember(activity) { PhysicalCardReader(activity) }
    val scope = rememberCoroutineScope()
    var kind by remember { mutableStateOf(PhysicalCardKind.MY_NUMBER_CARD) }
    var accessCode by remember { mutableStateOf("") }
    var includePortrait by remember { mutableStateOf(false) }
    var collectPassportEvidence by remember { mutableStateOf(true) }
    var licencePin2 by remember { mutableStateOf("") }
    var licenceWithoutPin by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<PhysicalCardData?>(null) }
    var failure by remember { mutableStateOf<PhysicalCardReadException?>(null) }
    var availability by remember { mutableStateOf(reader.availability) }
    var job by remember { mutableStateOf<Job?>(null) }

    DisposableEffect(activity, reader) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE) {
                job?.cancel()
                accessCode = ""
                licencePin2 = ""
                result?.clearPassportEvidence()
                result = null
                failure = null
            }
            if (event == Lifecycle.Event.ON_RESUME) availability = reader.availability
        }
        activity.lifecycle.addObserver(observer)
        onDispose {
            activity.lifecycle.removeObserver(observer)
            job?.cancel()
            result?.clearPassportEvidence()
        }
    }

    val reading = job != null
    val blocked = failure?.reason == Reason.PIN_BLOCKED
    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text("IC書類の読み取り") },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().heightIn(max = 440.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (result == null) {
                    for (option in PhysicalCardKind.entries) {
                        FilterChip(
                            selected = kind == option,
                            enabled = !reading,
                            onClick = {
                                if (option != kind) {
                                    accessCode = ""
                                    licencePin2 = ""
                                    includePortrait = false
                                    failure = null
                                    licenceWithoutPin = false
                                    kind = option
                                }
                            },
                            label = { Text(option.displayName()) },
                        )
                    }
                    if (kind == PhysicalCardKind.PASSPORT && availability == null && !reading) {
                        FilterChip(
                            selected = collectPassportEvidence,
                            onClick = { collectPassportEvidence = !collectPassportEvidence },
                            label = { Text("保存用の旅券データも読む") },
                        )
                    }
                    if (kind != PhysicalCardKind.PASSPORT && availability == null && !reading) {
                        FilterChip(
                            selected = includePortrait,
                            onClick = {
                                includePortrait = !includePortrait
                                accessCode = ""
                                licencePin2 = ""
                                failure = null
                            },
                            label = { Text("顔写真も読み取る") },
                        )
                    }
                    if (kind == PhysicalCardKind.DRIVING_LICENCE && !reading && availability == null && !blocked) {
                        FilterChip(
                            selected = licenceWithoutPin,
                            onClick = {
                                licenceWithoutPin = !licenceWithoutPin
                                accessCode = ""
                                licencePin2 = ""
                                failure = null
                            },
                            label = { Text("暗証番号を設定していない免許証") },
                        )
                    }
                    when {
                        reading -> {
                            LinearProgressIndicator(Modifier.fillMaxWidth())
                            Text("書類を端末のNFC読み取り位置に重ね、完了するまで動かさないでください。")
                        }
                        availability == Reason.NFC_DISABLED -> {
                            Text("NFCが無効です。設定から有効にしてください。")
                            TextButton(onClick = { activity.startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) }) {
                                Text("NFC設定")
                            }
                        }
                        availability != null -> Text("この端末ではNFC読み取りを利用できません。")
                        !blocked && !licenceWithoutPin -> {
                            val passport = kind == PhysicalCardKind.PASSPORT
                            val cardCodeB = kind == PhysicalCardKind.MY_NUMBER_CARD && includePortrait
                            OutlinedTextField(
                                value = accessCode,
                                onValueChange = { value ->
                                    accessCode = if (passport) {
                                        value.uppercase().filter { it in 'A'..'Z' || it in '0'..'9' || it == '<' }.take(44)
                                    } else {
                                        value.filter { it in '0'..'9' }.take(if (cardCodeB) 14 else 4)
                                    }
                                },
                                label = {
                                    Text(when (kind) {
                                        PhysicalCardKind.MY_NUMBER_CARD ->
                                            if (cardCodeB) "照合番号B（14桁）" else "券面事項入力補助用暗証番号（4桁）"
                                        PhysicalCardKind.DRIVING_LICENCE -> "運転免許証の暗証番号1（4桁）"
                                        PhysicalCardKind.PASSPORT -> "MRZの下段（44文字）"
                                    })
                                },
                                isError = passport && accessCode.length == 44 && !kind.acceptsAccessCode(accessCode),
                                supportingText = when {
                                    cardCodeB -> ({
                                        Text("券面の生年月日（和暦6桁）、カードの有効期限の西暦4桁、セキュリティコード4桁を順に入力してください。")
                                    })
                                    passport -> ({
                                        if (accessCode.length == 44 && !kind.acceptsAccessCode(accessCode)) {
                                            Text("MRZの検査数字が一致しません。券面の下段を確認してください。")
                                        } else {
                                            Text("顔写真のページ下部にある2行のうち、下の行を < も含めて入力してください。")
                                        }
                                    })
                                    else -> null
                                },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                visualTransformation = PasswordVisualTransformation(),
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = if (passport) KeyboardType.Password else KeyboardType.NumberPassword,
                                    capitalization = if (passport) KeyboardCapitalization.Characters else KeyboardCapitalization.None,
                                    autoCorrectEnabled = false,
                                ),
                            )
                            if (kind == PhysicalCardKind.DRIVING_LICENCE && includePortrait) {
                                OutlinedTextField(
                                    value = licencePin2,
                                    onValueChange = { licencePin2 = it.filter { digit -> digit in '0'..'9' }.take(4) },
                                    label = { Text("運転免許証の暗証番号2（4桁）") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                    visualTransformation = PasswordVisualTransformation(),
                                    keyboardOptions = KeyboardOptions(
                                        keyboardType = KeyboardType.NumberPassword,
                                        autoCorrectEnabled = false,
                                    ),
                                )
                            }
                        }
                    }
                    if (!reading) {
                        failure?.let {
                            Text(
                                it.description(myNumberCodeB = kind == PhysicalCardKind.MY_NUMBER_CARD && includePortrait),
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                } else {
                    result?.let { CardAttributes(it, includePortrait) }
                    if (result?.hasPassportEvidence == true) {
                        Text("顔写真と発行者署名を含む旅券データを保存できます。保存済みの旅券データは更新されます。")
                    }
                    if (result?.portrait != null) {
                        Text("書類の種類ごとに1枚保存します。同じ種類の保存済み写真は更新されます。")
                    }
                }
            }
        },
        confirmButton = {
            val selected = result
            val portrait = selected?.portrait
            if (selected?.hasPassportEvidence == true) {
                Button(onClick = { onSavePassport(selected) }) { Text("旅券データを暗号化して保存") }
            } else if (selected != null && portrait != null) {
                Button(onClick = { onSave(selected.kind, portrait) }) { Text("暗号化して保存") }
            } else if (selected == null && availability == null && !blocked) {
                val input = if (licenceWithoutPin) null else accessCode
                val pin2 = licencePin2.takeIf { kind == PhysicalCardKind.DRIVING_LICENCE && includePortrait && !licenceWithoutPin }
                Button(
                    enabled = !reading && kind.acceptsAccessCode(input, includePortrait, pin2),
                    onClick = {
                        accessCode = ""
                        licencePin2 = ""
                        failure = null
                        val readJob = scope.launch(start = CoroutineStart.LAZY) {
                            try {
                                result = if (kind == PhysicalCardKind.PASSPORT && collectPassportEvidence) {
                                    reader.readPassportForStorage(checkNotNull(input))
                                } else {
                                    reader.read(kind, input, includePortrait, pin2)
                                }
                            } catch (error: PhysicalCardReadException) {
                                failure = error
                            } finally {
                                job = null
                            }
                        }
                        job = readJob
                        readJob.start()
                    },
                ) { Text("読み取りを開始") }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(if (reading) "キャンセル" else "閉じる") }
        },
    )
}

@Composable
internal fun CardAttributes(data: PhysicalCardData, includePortrait: Boolean) {
    Text(data.kind.displayName(), style = MaterialTheme.typography.titleMedium)
    Text("ICチップの記録を読み取りました。発行元と本人の確認は行っていません。")
    val portrait = data.portrait
    if (portrait != null) {
        Image(
            bitmap = portrait.asImageBitmap(),
            contentDescription = "ICチップに記録された顔写真",
            modifier = Modifier.fillMaxWidth().heightIn(max = 176.dp),
        )
    } else if (includePortrait) {
        Text("顔写真を表示できませんでした。")
    }
    val passport = data.kind == PhysicalCardKind.PASSPORT
    val licence = data.kind == PhysicalCardKind.DRIVING_LICENCE
    CardField(if (licence) "氏名（交付時）" else "氏名", data.name)
    CardField(if (passport) "生年月日（YYMMDD）" else "生年月日", data.dateOfBirth)
    data.address?.let { CardField(if (licence) "住所（交付時）" else "住所", it) }
    val sex = when (data.sex) {
        "M" -> "男"
        "F" -> "女"
        "X" -> "その他"
        else -> null
    }
    sex?.let { CardField("性別", it) }
    data.nationality?.let { CardField("国籍", it) }
    data.expiryDate?.let { CardField(if (passport) "有効期限（YYMMDD）" else "有効期限", it) }
}

@Composable
private fun CardField(label: String, value: String) {
    Text(label, style = MaterialTheme.typography.labelMedium)
    Text(value, style = MaterialTheme.typography.bodyLarge)
}

internal fun PhysicalCardKind.displayName(): String = when (this) {
    PhysicalCardKind.MY_NUMBER_CARD -> "マイナンバーカード"
    PhysicalCardKind.DRIVING_LICENCE -> "IC運転免許証"
    PhysicalCardKind.PASSPORT -> "ICパスポート"
}

private fun PhysicalCardReadException.description(myNumberCodeB: Boolean): String {
    val credential = when {
        myNumberCodeB -> "照合番号B"
        failedPinNumber != null -> "暗証番号$failedPinNumber"
        else -> "暗証番号"
    }
    return when (reason) {
        Reason.INVALID_ACCESS_CODE -> "読み取りに使う入力を確認してください。"
        Reason.NFC_UNAVAILABLE -> "この端末ではNFC読み取りを利用できません。"
        Reason.NFC_DISABLED -> "端末の設定でNFCを有効にしてください。"
        Reason.TIMED_OUT -> "読み取り時間を過ぎました。書類を用意してから開始してください。"
        Reason.WRONG_CARD -> "選択した種類と異なる書類です。"
        Reason.INCORRECT_PIN -> remainingAttempts?.let { "${credential}が違います。残り${it}回です。" }
            ?: "${credential}が違います。連続して失敗するとロックされます。"
        Reason.PIN_REQUIRED -> "この免許証は暗証番号1が必要です。"
        Reason.PIN_BLOCKED -> "${credential}がロックされています。発行元にお問い合わせください。"
        Reason.CONNECTION_LOST -> "書類との接続が切れました。書類が動かないように重ね直してください。"
        Reason.UNSUPPORTED_PASSPORT -> "このパスポートのICチップの認証方式には対応していません。"
        Reason.PASSPORT_ACCESS_FAILED -> "パスポートを読み取れませんでした。MRZと書類を確認してください。"
        Reason.INVALID_CARD_DATA -> "ICチップから必要な情報を取得できませんでした。"
    }
}
