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

class MainActivity : ComponentActivity() {
    private var formId by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        formId = if (savedInstanceState != null) savedInstanceState.getString("formId") else formFrom(intent)
        enableEdgeToEdge()
        setContent {
            SoraneTheme {
                val id = formId
                val session: ProcedureSession = viewModel()
                if (id != null) {
                    key(id) {
                        OnlineProcedureScreen(this@MainActivity, id, session) {
                            session.reset(null)
                            formId = null
                        }
                    }
                } else {
                    val vm: SendViewModel = viewModel()
                    SendAppScreen(vm, this@MainActivity) { formId = it }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        formFrom(intent)?.let { formId = it }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("formId", formId)
        super.onSaveInstanceState(outState)
    }

    private fun formFrom(intent: Intent): String? =
        intent.takeIf { it.action == Intent.ACTION_VIEW }?.dataString?.let(::onlineProcedureId)
}
