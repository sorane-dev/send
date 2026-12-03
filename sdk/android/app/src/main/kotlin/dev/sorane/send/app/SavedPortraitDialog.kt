// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.activity.ComponentActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.withResumed
import dev.sorane.send.android.PasskeyPortraitStore
import dev.sorane.send.android.PhysicalCardKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
internal fun SavedPortraitDialog(activity: ComponentActivity, store: PasskeyPortraitStore, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var cards by remember { mutableStateOf<PasskeyPortraitStore.SavedCards?>(null) }
    var busy by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    var deletion by remember { mutableStateOf<PhysicalCardKind?>(null) }

    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE) {
                cards = null
                deletion = null
            }
        }
        activity.lifecycle.addObserver(observer)
        onDispose { activity.lifecycle.removeObserver(observer) }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text("Saved identity documents") },
        text = {
            Column(
                Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val photos = cards?.portraits
                when {
                    busy -> Text("Checking your passkey.")
                    photos == null && notice == null -> Text("Use your passkey to decrypt the saved data.")
                    photos?.isEmpty() == true && cards?.passport == null -> Text("No saved identity documents.")
                }
                photos?.forEach { (kind, bitmap) ->
                    Text(kind.displayName(), style = MaterialTheme.typography.titleMedium)
                    Image(
                        bitmap = bitmap.asImageBitmap(),
                        contentDescription = "Encrypted saved portrait",
                        modifier = Modifier.fillMaxWidth().heightIn(max = 160.dp),
                    )
                    TextButton(onClick = { deletion = kind }) { Text("Delete this portrait") }
                }
                cards?.passport?.let { passport ->
                    CardAttributes(passport, includePortrait = false)
                    TextButton(onClick = { deletion = PhysicalCardKind.PASSPORT }) { Text("Delete passport data") }
                }
                notice?.let { Text(it) }
            }
        },
        confirmButton = {
            if (cards == null) {
                Button(
                    enabled = !busy,
                    onClick = {
                        busy = true
                        notice = null
                        scope.launch {
                            try {
                                val unlocked = store.loadCards(activity)
                                activity.lifecycle.withResumed { cards = unlocked }
                            } catch (error: CancellationException) {
                                throw error
                            } catch (error: Exception) {
                                notice = portraitOperationMessage(error, "view")
                            } finally {
                                busy = false
                            }
                        }
                    },
                ) { Text("Open with passkey") }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )

    deletion?.let { kind ->
        val payload = if (kind == PhysicalCardKind.PASSPORT) "Passport data" else "portrait"
        AlertDialog(
            onDismissRequest = { deletion = null },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("Delete saved ${payload}") },
            text = { Text("Delete the saved ${payload} for ${kind.displayName()}?") },
            confirmButton = {
                TextButton(onClick = {
                    deletion = null
                    cards = null
                    busy = true
                    notice = null
                    scope.launch {
                        try {
                            store.delete(activity, kind)
                            notice = "Deleted ${payload}."
                        } catch (error: CancellationException) {
                            throw error
                        } catch (error: Exception) {
                            notice = portraitOperationMessage(error, "delete", payload)
                        } finally {
                            busy = false
                        }
                    }
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { deletion = null }) { Text("Cancel") } },
        )
    }
}

internal fun portraitOperationMessage(error: Exception, operation: String, payload: String = "identity document data"): String = when (error) {
    is PasskeyPortraitStore.PromptCancelledException -> "Cancelled the ${operation} operation."
    is PasskeyPortraitStore.PrfUnavailableException -> "A PRF-capable passkey is required."
    is PasskeyPortraitStore.ImportNotEligibleException ->
        "Local My Number Card saving is only for users whose device or card does not support カード代替電磁的記録. Confirm eligibility or use Android My Number Card."
    else -> "Could not ${operation} ${payload}. Check your passkey and app settings."
}
