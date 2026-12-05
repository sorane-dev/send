// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.content.Intent
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import dev.sorane.send.android.CardImportEligibilityReason
import dev.sorane.send.android.CardSubstituteDeviceSupport
import dev.sorane.send.android.PasskeyPortraitStore
import dev.sorane.send.android.PhysicalCardData
import dev.sorane.send.android.PhysicalCardImportPolicy
import dev.sorane.send.android.PhysicalCardKind
import dev.sorane.send.android.PhysicalCardReadException
import dev.sorane.send.android.PhysicalCardReadException.Reason
import dev.sorane.send.android.PhysicalCardReader
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

@Composable
internal fun PhysicalCardDialog(
    activity: ComponentActivity,
    initialKind: PhysicalCardKind = PhysicalCardKind.MY_NUMBER_CARD,
    onDismiss: () -> Unit,
    onSaveCard: (PhysicalCardData, Boolean, Boolean) -> Unit,
    onSavePassport: (PhysicalCardData) -> Unit,
) {
    val reader = remember(activity) { PhysicalCardReader(activity) }
    val deviceSupport = remember(activity) { PhysicalCardImportPolicy.detectAndroidDeviceSupport(activity) }
    val scope = rememberCoroutineScope()
    var kind by remember { mutableStateOf(initialKind) }
    var accessCode by remember { mutableStateOf("") }
    var myNumberPinForEf01 by remember { mutableStateOf("") }
    var includePortrait by remember { mutableStateOf(true) }
    var includeIndividualNumber by remember { mutableStateOf(false) }
    var collectPassportEvidence by remember { mutableStateOf(true) }
    var licencePin2 by remember { mutableStateOf("") }
    var licenceWithoutPin by remember { mutableStateOf(false) }
    var myNumberAttestedUnavailable by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<PhysicalCardData?>(null) }
    var failure by remember { mutableStateOf<PhysicalCardReadException?>(null) }
    var availability by remember { mutableStateOf(reader.availability) }
    var job by remember { mutableStateOf<Job?>(null) }

    DisposableEffect(activity, reader) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE) {
                job?.cancel()
                accessCode = ""
                myNumberPinForEf01 = ""
                licencePin2 = ""
                myNumberAttestedUnavailable = false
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
        title = { Text("NFCで証明書を取り込む") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 460.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (result == null) {
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        for (option in PhysicalCardKind.entries) {
                            FilterChip(
                                selected = kind == option,
                                enabled = !reading,
                                onClick = {
                                    if (option != kind) {
                                        accessCode = ""
                                        myNumberPinForEf01 = ""
                                        licencePin2 = ""
                                        includePortrait = option != PhysicalCardKind.PASSPORT
                                        includeIndividualNumber = false
                                        myNumberAttestedUnavailable = false
                                        failure = null
                                        licenceWithoutPin = false
                                        kind = option
                                    }
                                },
                                label = { Text(option.displayName()) },
                            )
                        }
                    }

                    if (kind == PhysicalCardKind.MY_NUMBER_CARD && !reading) {
                        Text(
                            text = if (deviceSupport == CardSubstituteDeviceSupport.UNSUPPORTED) {
                                "この端末は Android マイナンバーカード（カード代替電磁的記録）非対応のため、ローカルPasskey保護で保存できます。"
                            } else {
                                "通常の本人確認は OS Wallet（カード代替電磁的記録）を推奨します。番号提出シナリオや非対応カード（15歳未満・顔認証カード等）向けにローカルPasskey保護保存が可能です。"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    if (kind == PhysicalCardKind.PASSPORT && availability == null && !reading) {
                        FilterChip(
                            selected = collectPassportEvidence,
                            onClick = { collectPassportEvidence = !collectPassportEvidence },
                            label = { Text("旅券データをローカル控えとして保存") },
                        )
                    }

                    if (kind != PhysicalCardKind.PASSPORT && availability == null && !reading) {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FilterChip(
                                selected = includePortrait,
                                onClick = {
                                    includePortrait = !includePortrait
                                    accessCode = ""
                                    myNumberPinForEf01 = ""
                                    licencePin2 = ""
                                    failure = null
                                },
                                label = { Text("顔写真を読み取る") },
                            )
                            if (kind == PhysicalCardKind.DRIVING_LICENCE && !blocked) {
                                FilterChip(
                                    selected = licenceWithoutPin,
                                    onClick = {
                                        licenceWithoutPin = !licenceWithoutPin
                                        accessCode = ""
                                        licencePin2 = ""
                                        failure = null
                                    },
                                    label = { Text("暗証番号なし免許証") },
                                )
                            }
                        }
                    }

                    if (kind == PhysicalCardKind.MY_NUMBER_CARD && availability == null && !reading && !blocked) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = SoraneWarningAmber.copy(alpha = 0.12f),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    includeIndividualNumber = !includeIndividualNumber
                                    myNumberPinForEf01 = ""
                                },
                        ) {
                            Row(
                                modifier = Modifier.padding(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(
                                    checked = includeIndividualNumber,
                                    onCheckedChange = {
                                        includeIndividualNumber = it
                                        myNumberPinForEf01 = ""
                                    },
                                )
                                Column {
                                    Text(
                                        text = "個人番号（12桁）も読み取って暗号化保存する",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        text = "法定提出リクエスト時に選択的開示の対象にできます（Passkey保護・任意）。",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }

                    when {
                        reading -> {
                            LinearProgressIndicator(Modifier.fillMaxWidth())
                            Text("読取が完了するまで、カードを端末のNFCアンテナにかざしたままお待ちください。")
                        }
                        availability == Reason.NFC_DISABLED -> {
                            Text("NFCがオフになっています。設定から有効にしてください。")
                            TextButton(onClick = { activity.startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) }) {
                                Text("NFC設定を開く")
                            }
                        }
                        availability != null -> Text("この端末ではNFCスキャンを利用できません。")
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
                                    Text(
                                        when (kind) {
                                            PhysicalCardKind.MY_NUMBER_CARD ->
                                                if (cardCodeB) "照合番号B（14桁）" else "券面事項入力補助用PIN（4桁）"
                                            PhysicalCardKind.DRIVING_LICENCE -> "運転免許証 暗証番号1（4桁）"
                                            PhysicalCardKind.PASSPORT -> "MRZ 下段（44文字）"
                                        },
                                    )
                                },
                                isError = passport && accessCode.length == 44 && !kind.acceptsAccessCode(accessCode),
                                supportingText = when {
                                    cardCodeB -> ({
                                        Text("生年月日（和暦6桁）＋有効期限西暦（4桁）＋セキュリティコード（4桁）の順に入力")
                                    })
                                    passport -> ({
                                        if (accessCode.length == 44 && !kind.acceptsAccessCode(accessCode)) {
                                            Text("MRZのチェックディジットが一致しません。")
                                        } else {
                                            Text("顔写真ページ下部の2行目のうち下段（< を含む44文字）を入力")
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

                            if (kind == PhysicalCardKind.MY_NUMBER_CARD && includePortrait && includeIndividualNumber) {
                                OutlinedTextField(
                                    value = myNumberPinForEf01,
                                    onValueChange = { myNumberPinForEf01 = it.filter { d -> d in '0'..'9' }.take(4) },
                                    label = { Text("券面事項入力補助用PIN（4桁・個人番号読取用）") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth(),
                                    visualTransformation = PasswordVisualTransformation(),
                                    keyboardOptions = KeyboardOptions(
                                        keyboardType = KeyboardType.NumberPassword,
                                        autoCorrectEnabled = false,
                                    ),
                                )
                            }

                            if (kind == PhysicalCardKind.DRIVING_LICENCE && includePortrait) {
                                OutlinedTextField(
                                    value = licencePin2,
                                    onValueChange = { licencePin2 = it.filter { digit -> digit in '0'..'9' }.take(4) },
                                    label = { Text("運転免許証 暗証番号2（4桁・顔写真用）") },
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
                                text = it.description(myNumberCodeB = kind == PhysicalCardKind.MY_NUMBER_CARD && includePortrait),
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                } else {
                    val scanned = checkNotNull(result)
                    val previewProfile = remember(scanned) {
                        PasskeyPortraitStore.SavedCardProfile(
                            kind = scanned.kind,
                            name = scanned.name,
                            dateOfBirth = scanned.dateOfBirth,
                            address = scanned.address,
                            sex = scanned.sex,
                            nationality = scanned.nationality,
                            expiryDate = scanned.expiryDate,
                            individualNumber = scanned.individualNumber,
                            portrait = scanned.portrait,
                            hasPassportEvidence = scanned.hasPassportEvidence,
                        )
                    }
                    IdentityCardFace(
                        kind = scanned.kind,
                        unlocked = true,
                        profile = previewProfile,
                        expanded = true,
                    )
                    if (scanned.kind == PhysicalCardKind.PASSPORT) {
                        Text(
                            "発行国の署名は未検証です。この読み取り結果は端末内の控えとして扱われます。",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (!scanned.individualNumber.isNullOrBlank()) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = SoraneVerifiedGreen.copy(alpha = 0.12f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = "個人番号（12桁）を読み取りました（Passkey暗号化保存され、選択的開示時のみ使用されます）。",
                                modifier = Modifier.padding(10.dp),
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                    if (scanned.kind == PhysicalCardKind.MY_NUMBER_CARD) {
                        val decision = PhysicalCardImportPolicy.evaluate(
                            kind = scanned.kind,
                            deviceSupport = deviceSupport,
                            cardData = scanned,
                            userAttestedUnavailable = myNumberAttestedUnavailable,
                            forIndividualNumberSubmission = includeIndividualNumber,
                        )
                        when (decision.reason) {
                            CardImportEligibilityReason.DEVICE_UNSUPPORTED -> Text(
                                "非対応端末のためローカルPasskey保護保存が有効です。",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            CardImportEligibilityReason.CARD_HOLDER_UNDER_15 -> Text(
                                "15歳未満のカードのためローカルPasskey保護保存が有効です。",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            CardImportEligibilityReason.FACE_AUTH_OR_PIN_DISABLED_CARD -> Text(
                                "顔認証カード・PIN無効カードのためローカルPasskey保護保存が有効です。",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            CardImportEligibilityReason.INDIVIDUAL_NUMBER_SUBMISSION_OPT_IN -> Text(
                                "番号提出シナリオの選択的開示用として、Passkey保護保存が許可されました。",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            CardImportEligibilityReason.REQUIRES_ATTESTATION,
                            CardImportEligibilityReason.USER_ATTESTED_UNAVAILABLE -> {
                                Text(
                                    "この端末はOS標準のカード代替電磁的記録に対応している可能性があります。非対応またはローカル控えが必要な場合のみ確認チェックを入れて保存してください。",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { myNumberAttestedUnavailable = !myNumberAttestedUnavailable },
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Checkbox(
                                        checked = myNumberAttestedUnavailable,
                                        onCheckedChange = { myNumberAttestedUnavailable = it },
                                    )
                                    Text(
                                        "カード代替電磁的記録を利用できない端末・カードであることを確認しました",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                            CardImportEligibilityReason.ALWAYS_ALLOWED_DOCUMENT -> Unit
                        }
                    }
                }
            }
        },
        confirmButton = {
            val selected = result
            if (selected?.hasPassportEvidence == true) {
                Button(onClick = { onSavePassport(selected) }) { Text("Passkey暗号化して保存") }
            } else if (selected != null) {
                val saveDecision = PhysicalCardImportPolicy.evaluate(
                    kind = selected.kind,
                    deviceSupport = deviceSupport,
                    cardData = selected,
                    userAttestedUnavailable = myNumberAttestedUnavailable,
                    forIndividualNumberSubmission = includeIndividualNumber,
                )
                Button(
                    enabled = saveDecision.allowed,
                    onClick = { onSaveCard(selected, myNumberAttestedUnavailable, includeIndividualNumber) },
                ) { Text("Passkey暗号化して保存") }
            } else if (availability == null && !blocked) {
                val input = if (licenceWithoutPin) null else accessCode
                val pin2 = licencePin2.takeIf { kind == PhysicalCardKind.DRIVING_LICENCE && includePortrait && !licenceWithoutPin }
                val ef01Pin = myNumberPinForEf01.takeIf {
                    kind == PhysicalCardKind.MY_NUMBER_CARD && includePortrait && includeIndividualNumber
                }
                val readIndividual = kind == PhysicalCardKind.MY_NUMBER_CARD && includeIndividualNumber
                Button(
                    enabled = !reading && kind.acceptsAccessCode(
                        input = input,
                        includePortrait = if (kind == PhysicalCardKind.PASSPORT) false else includePortrait,
                        licencePin2 = pin2,
                        includeIndividualNumber = readIndividual,
                        myNumberInputPin = ef01Pin,
                    ),
                    onClick = {
                        val submittedInput = input
                        val submittedPin2 = pin2
                        val submittedEf01Pin = ef01Pin
                        accessCode = ""
                        myNumberPinForEf01 = ""
                        licencePin2 = ""
                        myNumberAttestedUnavailable = false
                        failure = null
                        val readJob = scope.launch(start = CoroutineStart.LAZY) {
                            try {
                                result = if (kind == PhysicalCardKind.PASSPORT && collectPassportEvidence) {
                                    reader.readPassportForStorage(checkNotNull(submittedInput))
                                } else {
                                    reader.read(
                                        kind = kind,
                                        accessCode = submittedInput,
                                        includePortrait = if (kind == PhysicalCardKind.PASSPORT) false else includePortrait,
                                        licencePin2 = submittedPin2,
                                        includeIndividualNumber = readIndividual,
                                        myNumberInputPin = submittedEf01Pin,
                                    )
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
                ) { Text("スキャン開始") }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(if (reading) "キャンセル" else "閉じる") }
        },
    )
}

internal fun PhysicalCardKind.displayName(): String = when (this) {
    PhysicalCardKind.MY_NUMBER_CARD -> "マイナンバーカード"
    PhysicalCardKind.DRIVING_LICENCE -> "運転免許証"
    PhysicalCardKind.PASSPORT -> "電子旅券（パスポート）"
}

private fun PhysicalCardReadException.description(myNumberCodeB: Boolean): String {
    val credential = when {
        myNumberCodeB -> "照合番号B"
        failedPinNumber != null -> "暗証番号$failedPinNumber"
        else -> "暗証番号"
    }
    return when (reason) {
        Reason.INVALID_ACCESS_CODE -> "入力したアクセスコード・暗証番号を確認してください。"
        Reason.NFC_UNAVAILABLE -> "この端末ではNFCを利用できません。"
        Reason.NFC_DISABLED -> "端末設定でNFCを有効にしてください。"
        Reason.TIMED_OUT -> "タイムアウトしました。カードを用意してもう一度お試しください。"
        Reason.WRONG_CARD -> "選択した種類と異なるカードが検出されました。"
        Reason.INCORRECT_PIN -> remainingAttempts?.let { "${credential}が正しくありません（残り${it}回）。" }
            ?: "${credential}が正しくありません。連続して誤るとロックされます。"
        Reason.PIN_REQUIRED -> "この運転免許証の読み取りには暗証番号1が必要です。"
        Reason.PIN_BLOCKED -> "${credential}がロックされています。発行窓口へお問い合わせください。"
        Reason.CONNECTION_LOST -> "読み取り中にカードが離れました。動かさずにかざして再試行してください。"
        Reason.UNSUPPORTED_PASSPORT -> "この電子旅券の認証方式には対応していません。"
        Reason.PASSPORT_ACCESS_FAILED -> "電子旅券を読み取れませんでした。MRZ入力を確認してください。"
        Reason.INVALID_CARD_DATA -> "ICチップから必要な情報を取得できませんでした。"
    }
}
