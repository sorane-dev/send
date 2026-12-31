package dev.sorane.send.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.sorane.send.onlineProcedureId
import dev.sorane.send.procedurePortalLink

class MainActivity : ComponentActivity() {
    private var formId by mutableStateOf<String?>(null)
    private var portalUrl by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            formId = savedInstanceState.getString("formId")
            portalUrl = savedInstanceState.getString("portalUrl")
        } else {
            handleIncomingIntent(intent)
        }
        enableEdgeToEdge()
        setContent {
            SoraneTheme {
                val activePortalLink = portalUrl?.let(::procedurePortalLink)
                val id = formId
                val session: ProcedureSession = viewModel()
                val portalSession: PortalSession = viewModel()
                when {
                    activePortalLink != null -> {
                        key(portalUrl) {
                            ProcedurePortalScreen(this@MainActivity, activePortalLink, portalSession) {
                                portalSession.reset(null)
                                portalUrl = null
                            }
                        }
                    }
                    id != null -> {
                        key(id) {
                            OnlineProcedureScreen(this@MainActivity, id, session) {
                                session.reset(null)
                                formId = null
                            }
                        }
                    }
                    else -> {
                        val vm: SendViewModel = viewModel()
                        SendAppScreen(vm, this@MainActivity) { formId = it }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("formId", formId)
        outState.putString("portalUrl", portalUrl)
        super.onSaveInstanceState(outState)
    }

    private fun handleIncomingIntent(intent: Intent) {
        val data = intent.takeIf { it.action == Intent.ACTION_VIEW }?.dataString ?: return
        if (procedurePortalLink(data) != null) {
            portalUrl = data
            formId = null
            return
        }
        onlineProcedureId(data)?.let {
            formId = it
            portalUrl = null
        }
    }
}
