// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.content.Intent
import android.graphics.Bitmap
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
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
import androidx.compose.ui.Alignment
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
import dev.sorane.send.android.CardImportEligibilityReason
import dev.sorane.send.android.CardSubstituteDeviceSupport
import dev.sorane.send.android.PhysicalCardData
import dev.sorane.send.android.PhysicalCardImportPolicy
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
        Text("Scan ID card or passport")
    }
    TextButton(onClick = { savedOpen = true }, enabled = !saving) { Text("Saved identity documents") }
    if (saving) Text("Protecting document data with a passkey.")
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
                    notice = "Passport data encrypted and saved."
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    notice = portraitOperationMessage(error, "Save", "Passport data")
                } finally {
                    saving = false
                }
            }
        },
        onSave = { cardData, portrait, attestedUnavailable ->
            open = false
            saving = true
            notice = null
            scope.launch {
                try {
                    store.save(
                        activity = activity,
                        kind = cardData.kind,
                        portrait = portrait,
                        cardData = cardData,
                        userAttestedCardSubstituteUnavailable = attestedUnavailable,
                    )
                    notice = "Portrait encrypted and saved."
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    notice = portraitOperationMessage(error, "Save")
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
    onSave: (PhysicalCardData, Bitmap, Boolean) -> Unit,
    onSavePassport: (PhysicalCardData) -> Unit,
) {
    val reader = remember(activity) { PhysicalCardReader(activity) }
    val deviceSupport = remember(activity) { PhysicalCardImportPolicy.detectAndroidDeviceSupport(activity) }
    val scope = rememberCoroutineScope()
    var kind by remember { mutableStateOf(PhysicalCardKind.MY_NUMBER_CARD) }
    var accessCode by remember { mutableStateOf("") }
    var includePortrait by remember { mutableStateOf(false) }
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
        title = { Text("Scan an identity document") },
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
                                    myNumberAttestedUnavailable = false
                                    failure = null
                                    licenceWithoutPin = false
                                    kind = option
                                }
                            },
                            label = { Text(option.displayName()) },
                        )
                    }
                    if (kind == PhysicalCardKind.MY_NUMBER_CARD && !reading) {
                        Text(
                            text = if (deviceSupport == CardSubstituteDeviceSupport.UNSUPPORTED) {
                                "This device does not support Android My Number Card attribute credentials (カード代替電磁的記録), such as limited-function devices (機能限定版). Local My Number Card import is enabled."
                            } else {
                                "Use Android My Number Card (カード代替電磁的記録) when available. Local My Number Card saving is for devices or cards that do not support it (e.g. limited-function mode, unsupported models, under 15, face-auth cards, or cards without a signing certificate)."
                            },
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (kind == PhysicalCardKind.PASSPORT && availability == null && !reading) {
                        FilterChip(
                            selected = collectPassportEvidence,
                            onClick = { collectPassportEvidence = !collectPassportEvidence },
                            label = { Text("Read passport data for saving") },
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
                            label = { Text("Read the portrait") },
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
                            label = { Text("Licence issued without PINs") },
                        )
                    }
                    when {
                        reading -> {
                            LinearProgressIndicator(Modifier.fillMaxWidth())
                            Text("Hold the document against the NFC antenna until the scan finishes.")
                        }
                        availability == Reason.NFC_DISABLED -> {
                            Text("NFC is off. Enable it in Settings.")
                            TextButton(onClick = { activity.startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) }) {
                                Text("NFC settings")
                            }
                        }
                        availability != null -> Text("NFC scanning is unavailable on this device.")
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
                                            if (cardCodeB) "Access number B (14 digits)" else "Card data entry PIN (4 digits)"
                                        PhysicalCardKind.DRIVING_LICENCE -> "Driving licence PIN 1 (4 digits)"
                                        PhysicalCardKind.PASSPORT -> "Bottom MRZ line (44 characters)"
                                    })
                                },
                                isError = passport && accessCode.length == 44 && !kind.acceptsAccessCode(accessCode),
                                supportingText = when {
                                    cardCodeB -> ({
                                        Text("Enter the six-digit Japanese-era birth date, four-digit Gregorian expiry year, and four-digit security code in that order.")
                                    })
                                    passport -> ({
                                        if (accessCode.length == 44 && !kind.acceptsAccessCode(accessCode)) {
                                            Text("The MRZ check digits do not match. Check the bottom line on the document.")
                                        } else {
                                            Text("Enter the lower of the two lines on the photo page, including all < characters.")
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
                                    label = { Text("Driving licence PIN 2 (4 digits)") },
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
                    val scanned = checkNotNull(result)
                    CardAttributes(scanned, includePortrait)
                    if (scanned.hasPassportEvidence) {
                        Text("You can save passport data including the portrait and issuer signature. This replaces any saved passport.")
                    }
                    if (scanned.portrait != null) {
                        Text("One portrait is stored per document type. Saving another replaces the previous one.")
                        if (scanned.kind == PhysicalCardKind.MY_NUMBER_CARD) {
                            val decision = PhysicalCardImportPolicy.evaluate(
                                kind = scanned.kind,
                                deviceSupport = deviceSupport,
                                cardData = scanned,
                                userAttestedUnavailable = myNumberAttestedUnavailable,
                            )
                            when (decision.reason) {
                                CardImportEligibilityReason.DEVICE_UNSUPPORTED -> {
                                    Text(
                                        "Local saving is enabled because this device does not support Android My Number Card attribute credentials (カード代替電磁的記録).",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                CardImportEligibilityReason.CARD_HOLDER_UNDER_15 -> {
                                    Text(
                                        "Local saving is enabled because card holders under 15 cannot add カード代替電磁的記録.",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                CardImportEligibilityReason.FACE_AUTH_OR_PIN_DISABLED_CARD -> {
                                    Text(
                                        "Local saving is enabled because this card's 4-digit PIN is disabled or locked (e.g. face-auth My Number Card).",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                CardImportEligibilityReason.REQUIRES_ATTESTATION,
                                CardImportEligibilityReason.USER_ATTESTED_UNAVAILABLE -> {
                                    Text(
                                        "This device may support Android My Number Card (カード代替電磁的記録). Prefer the OS wallet when supported. Only save locally if your device or card cannot use カード代替電磁的記録.",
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
                                            "My device or card cannot use カード代替電磁的記録 (e.g. limited-function mode, unsupported model, or no signing certificate).",
                                            style = MaterialTheme.typography.bodySmall,
                                        )
                                    }
                                }
                                CardImportEligibilityReason.ALWAYS_ALLOWED_DOCUMENT -> Unit
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            val selected = result
            val portrait = selected?.portrait
            if (selected?.hasPassportEvidence == true) {
                Button(onClick = { onSavePassport(selected) }) { Text("Encrypt and save passport data") }
            } else if (selected != null && portrait != null) {
                val saveDecision = PhysicalCardImportPolicy.evaluate(
                    kind = selected.kind,
                    deviceSupport = deviceSupport,
                    cardData = selected,
                    userAttestedUnavailable = myNumberAttestedUnavailable,
                )
                Button(
                    enabled = saveDecision.allowed,
                    onClick = { onSave(selected, portrait, myNumberAttestedUnavailable) },
                ) { Text("Encrypt and save") }
            } else if (selected == null && availability == null && !blocked) {
                val input = if (licenceWithoutPin) null else accessCode
                val pin2 = licencePin2.takeIf { kind == PhysicalCardKind.DRIVING_LICENCE && includePortrait && !licenceWithoutPin }
                Button(
                    enabled = !reading && kind.acceptsAccessCode(input, includePortrait, pin2),
                    onClick = {
                        accessCode = ""
                        licencePin2 = ""
                        myNumberAttestedUnavailable = false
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
                ) { Text("Start scan") }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(if (reading) "Cancel" else "Close") }
        },
    )
}

@Composable
internal fun CardAttributes(data: PhysicalCardData, includePortrait: Boolean) {
    Text(data.kind.displayName(), style = MaterialTheme.typography.titleMedium)
    Text("Chip data read. Issuer and holder verification were not performed.")
    val portrait = data.portrait
    if (portrait != null) {
        Image(
            bitmap = portrait.asImageBitmap(),
            contentDescription = "Portrait from document chip",
            modifier = Modifier.fillMaxWidth().heightIn(max = 176.dp),
        )
    } else if (includePortrait) {
        Text("Could not display the portrait.")
    }
    val passport = data.kind == PhysicalCardKind.PASSPORT
    val licence = data.kind == PhysicalCardKind.DRIVING_LICENCE
    CardField(if (licence) "Name at issuance" else "Name", data.name)
    CardField(if (passport) "Date of birth (YYMMDD)" else "Date of birth", data.dateOfBirth)
    data.address?.let { CardField(if (licence) "Address at issuance" else "Address", it) }
    val sex = when (data.sex) {
        "M" -> "Male"
        "F" -> "Female"
        "X" -> "Other"
        else -> null
    }
    sex?.let { CardField("Sex", it) }
    data.nationality?.let { CardField("Nationality", it) }
    data.expiryDate?.let { CardField(if (passport) "Expiry date (YYMMDD)" else "Expiry date", it) }
}

@Composable
private fun CardField(label: String, value: String) {
    Text(label, style = MaterialTheme.typography.labelMedium)
    Text(value, style = MaterialTheme.typography.bodyLarge)
}

internal fun PhysicalCardKind.displayName(): String = when (this) {
    PhysicalCardKind.MY_NUMBER_CARD -> "My Number Card"
    PhysicalCardKind.DRIVING_LICENCE -> "IC driving licence"
    PhysicalCardKind.PASSPORT -> "Electronic passport"
}

private fun PhysicalCardReadException.description(myNumberCodeB: Boolean): String {
    val credential = when {
        myNumberCodeB -> "Access number B"
        failedPinNumber != null -> "PIN $failedPinNumber"
        else -> "PIN"
    }
    return when (reason) {
        Reason.INVALID_ACCESS_CODE -> "Check the information used to access the document."
        Reason.NFC_UNAVAILABLE -> "NFC scanning is unavailable on this device."
        Reason.NFC_DISABLED -> "Enable NFC in device settings."
        Reason.TIMED_OUT -> "The scan timed out. Have the document ready before starting."
        Reason.WRONG_CARD -> "The document does not match the selected type."
        Reason.INCORRECT_PIN -> remainingAttempts?.let { "Incorrect ${credential}. Attempts remaining: ${it}." }
            ?: "Incorrect ${credential}. Repeated attempts can lock the document."
        Reason.PIN_REQUIRED -> "This driving licence requires PIN 1."
        Reason.PIN_BLOCKED -> "${credential} is locked. Contact the issuer."
        Reason.CONNECTION_LOST -> "The document disconnected. Hold it still against the NFC antenna and try again."
        Reason.UNSUPPORTED_PASSPORT -> "This passport chip authentication method is unsupported."
        Reason.PASSPORT_ACCESS_FAILED -> "Could not read the passport. Check the MRZ and the document."
        Reason.INVALID_CARD_DATA -> "The chip did not provide the required information."
    }
}
