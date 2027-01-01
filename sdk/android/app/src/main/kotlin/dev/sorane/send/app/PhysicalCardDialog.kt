// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.content.Intent
import android.provider.Settings
import androidx.activity.ComponentActivity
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import dev.sorane.send.MikakiIntakeClient
import dev.sorane.send.MikakiIntakeContract
import dev.sorane.send.MikakiIntakeException
import dev.sorane.send.android.PasskeyPortraitStore
import dev.sorane.send.android.PhysicalCardData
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
    onSaveCard: (PhysicalCardData) -> Unit,
    onSavePassport: (PhysicalCardData) -> Unit,
    onMikakiLinkLaunched: (List<Int>) -> Unit = {},
) {
    val reader = remember(activity) { PhysicalCardReader(activity) }
    val scope = rememberCoroutineScope()
    var kind by remember { mutableStateOf(initialKind) }
    var accessCode by remember { mutableStateOf("") }
    var includePortrait by remember { mutableStateOf(initialKind == PhysicalCardKind.DRIVING_LICENCE) }
    var collectPassportEvidence by remember { mutableStateOf(true) }
    var passportLinkToMikaki by remember { mutableStateOf(false) }
    var mikakiIssuerOrigin by remember { mutableStateOf(MikakiIntakeContract.DEFAULT_MIKAKI_ISSUER_ORIGIN) }
    var licencePin2 by remember { mutableStateOf("") }
    var licenceWithoutPin by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<PhysicalCardData?>(null) }
    var failure by remember { mutableStateOf<PhysicalCardReadException?>(null) }
    var failureMessage by remember { mutableStateOf<String?>(null) }
    var statusNote by remember { mutableStateOf<String?>(null) }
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
                failureMessage = null
                statusNote = null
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
                                        licencePin2 = ""
                                        includePortrait = option == PhysicalCardKind.DRIVING_LICENCE
                                        failure = null
                                        failureMessage = null
                                        statusNote = null
                                        licenceWithoutPin = false
                                        passportLinkToMikaki = false
                                        kind = option
                                    }
                                },
                                label = { Text(option.displayName()) },
                            )
                        }
                    }

                    if (kind == PhysicalCardKind.MY_NUMBER_CARD && !reading) {
                        Text(
                            "4桁の暗証番号で読み取り、顔写真・個人番号・基本情報をこの端末に暗号化保存します。",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }

                    if (kind == PhysicalCardKind.PASSPORT && availability == null && !reading) {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FilterChip(
                                selected = !passportLinkToMikaki,
                                onClick = {
                                    passportLinkToMikaki = false
                                    failure = null
                                    failureMessage = null
                                },
                                label = { Text("端末ウォレットに保存") },
                            )
                            FilterChip(
                                selected = passportLinkToMikaki,
                                onClick = {
                                    passportLinkToMikaki = true
                                    failure = null
                                    failureMessage = null
                                },
                                label = { Text("Mikaki へ本人確認連携") },
                            )
                        }
                        if (passportLinkToMikaki) {
                            Text(
                                "顔写真（DG2）は読み取らず送信しません。EF.DG1・EF.SOD（および取得可能な場合のみ EF.DG11）を検証のために一時送信し、システムブラウザで本人確認・連携承認を開きます。",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            val originInvalid = remember(mikakiIssuerOrigin) {
                                runCatching { MikakiIntakeContract.validateExternalIssuerOrigin(mikakiIssuerOrigin.trim()) }.isFailure
                            }
                            OutlinedTextField(
                                value = mikakiIssuerOrigin,
                                onValueChange = { mikakiIssuerOrigin = it },
                                label = { Text("Mikaki サーバー（HTTPS オリジン）") },
                                isError = originInvalid,
                                supportingText = if (originInvalid) {
                                    { Text("send.sorane.dev 以外の HTTPS オリジンを入力してください。") }
                                } else {
                                    null
                                },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Uri,
                                    autoCorrectEnabled = false,
                                ),
                            )
                        } else {
                            FilterChip(
                                selected = collectPassportEvidence,
                                onClick = { collectPassportEvidence = !collectPassportEvidence },
                                label = { Text("旅券データをローカル控えとして保存") },
                            )
                        }
                    }

                    if (kind == PhysicalCardKind.DRIVING_LICENCE && availability == null && !reading) {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FilterChip(
                                selected = includePortrait,
                                onClick = {
                                    includePortrait = !includePortrait
                                    if (kind == PhysicalCardKind.DRIVING_LICENCE) {
                                        accessCode = ""
                                        licencePin2 = ""
                                    }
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

                    when {
                        reading -> {
                            LinearProgressIndicator(Modifier.fillMaxWidth())
                            Text(
                                statusNote
                                    ?: "読取が完了するまで、カードを端末のNFCアンテナにかざしたままお待ちください。",
                            )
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
                            OutlinedTextField(
                                value = accessCode,
                                onValueChange = { value ->
                                    accessCode = if (passport) {
                                        value.uppercase().filter { it in 'A'..'Z' || it in '0'..'9' || it == '<' }.take(44)
                                    } else {
                                        value.filter { it in '0'..'9' }.take(4)
                                    }
                                },
                                label = {
                                    Text(
                                        when (kind) {
                                            PhysicalCardKind.MY_NUMBER_CARD -> "券面事項入力補助用PIN（4桁）"
                                            PhysicalCardKind.DRIVING_LICENCE -> "運転免許証 暗証番号1（4桁）"
                                            PhysicalCardKind.PASSPORT -> "MRZ 下段（44文字）"
                                        },
                                    )
                                },
                                isError = passport && accessCode.length == 44 && !kind.acceptsAccessCode(accessCode),
                                supportingText = when {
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
                        (failureMessage ?: failure?.description(kind))?.let {
                            Text(
                                text = it,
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
                                text = "個人番号（12桁）もこの端末に暗号化保存します。",
                                modifier = Modifier.padding(10.dp),
                                style = MaterialTheme.typography.bodySmall,
                            )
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
                Button(onClick = { onSaveCard(selected) }) { Text("Passkey暗号化して保存") }
            } else if (availability == null && !blocked) {
                val input = if (licenceWithoutPin) null else accessCode
                val pin2 = licencePin2.takeIf { kind == PhysicalCardKind.DRIVING_LICENCE && includePortrait && !licenceWithoutPin }
                val linkingPassportToMikaki = kind == PhysicalCardKind.PASSPORT && passportLinkToMikaki
                val validatedOrigin = remember(linkingPassportToMikaki, mikakiIssuerOrigin) {
                    if (linkingPassportToMikaki) {
                        runCatching { MikakiIntakeContract.validateExternalIssuerOrigin(mikakiIssuerOrigin.trim()) }.getOrNull()
                    } else {
                        null
                    }
                }
                val canStart = if (kind == PhysicalCardKind.MY_NUMBER_CARD) {
                    kind.acceptsAccessCode(input)
                } else {
                    kind.acceptsAccessCode(input, includePortrait, pin2) &&
                        (!linkingPassportToMikaki || validatedOrigin != null)
                }
                Button(
                    enabled = !reading && canStart,
                    onClick = {
                        accessCode = ""
                        licencePin2 = ""
                        failure = null
                        failureMessage = null
                        statusNote = null
                        val readJob = scope.launch(start = CoroutineStart.LAZY) {
                            try {
                                if (linkingPassportToMikaki) {
                                    val origin = checkNotNull(validatedOrigin)
                                    val payload = reader.readPassportForMikakiLinkOnly(checkNotNull(input))
                                    statusNote = "Mikaki で電子旅券の署名を検証しています…"
                                    val response = MikakiIntakeClient(origin).submitPassportLinkOnly(payload.requestJson)
                                    val opened = MikakiBrowserLauncher.openApprovalInSystemBrowser(activity, response.approvalUrl)
                                    if (!opened) {
                                        failureMessage = "システムブラウザを開けませんでした。"
                                    } else {
                                        onMikakiLinkLaunched(response.checkedDataGroups)
                                    }
                                } else {
                                    result = when {
                                        kind == PhysicalCardKind.MY_NUMBER_CARD -> reader.readMyNumberForWallet(
                                            inputPin = checkNotNull(input),
                                        )
                                        kind == PhysicalCardKind.PASSPORT && collectPassportEvidence ->
                                            reader.readPassportForStorage(checkNotNull(input))
                                        else -> reader.read(
                                            kind = kind,
                                            accessCode = input,
                                            includePortrait = includePortrait,
                                            licencePin2 = pin2,
                                        )
                                    }
                                }
                            } catch (error: PhysicalCardReadException) {
                                failure = error
                            } catch (error: MikakiIntakeException) {
                                failureMessage = MikakiBrowserLauncher.describeIntakeError(error)
                            } finally {
                                statusNote = null
                                job = null
                            }
                        }
                        job = readJob
                        readJob.start()
                    },
                ) { Text(if (linkingPassportToMikaki) "スキャンして Mikaki へ送信" else "スキャン開始") }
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

private fun PhysicalCardReadException.description(kind: PhysicalCardKind): String {
    val credential = when {
        kind == PhysicalCardKind.MY_NUMBER_CARD -> "券面事項入力補助用PIN"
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
        Reason.PIN_BLOCKED -> if (kind == PhysicalCardKind.MY_NUMBER_CARD) {
            "券面事項入力補助用PINが使えないカードです。暗証番号の設定・ロック状態は市区町村の窓口で確認できます。"
        } else {
            "${credential}がロックされています。発行窓口へお問い合わせください。"
        }
        Reason.CONNECTION_LOST -> "読み取り中にカードが離れました。動かさずにかざして再試行してください。"
        Reason.UNSUPPORTED_PASSPORT -> "この電子旅券の認証方式には対応していません。"
        Reason.PASSPORT_ACCESS_FAILED -> "電子旅券を読み取れませんでした。MRZ入力を確認してください。"
        Reason.INVALID_CARD_DATA -> "ICチップから必要な情報を取得できませんでした。"
    }
}
