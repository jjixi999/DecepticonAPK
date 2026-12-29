// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.*
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.*
import androidx.compose.ui.graphics.*
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.*
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MaterialTheme(darkColorScheme(primary = Purple, background = Dark, surface = Color(0xFF160826))) {
                Surface(Modifier.fillMaxSize(), color = Dark) { App() }
            }
        }
    }
}

@Composable
fun App(model: AnalyzerViewModel = viewModel()) {
    val context = LocalContext.current
    val preferences = remember {
        context.getSharedPreferences("decepticon_consent", android.content.Context.MODE_PRIVATE)
    }
    var agreed by remember {
        mutableStateOf(
            preferences.getBoolean("terms_accepted", false) &&
                preferences.getBoolean("usage_accepted", false)
        )
    }
    var termsAccepted by rememberSaveable { mutableStateOf(false) }
    var usageAccepted by rememberSaveable { mutableStateOf(false) }

    if (!agreed) {
        ConsentDialog(
            termsAccepted = termsAccepted,
            usageAccepted = usageAccepted,
            onTermsChanged = { termsAccepted = it },
            onUsageChanged = { usageAccepted = it },
            onDecline = { android.os.Process.killProcess(android.os.Process.myPid()) },
            onAccept = {
                preferences.edit()
                    .putBoolean("terms_accepted", true)
                    .putBoolean("usage_accepted", true)
                    .apply()
                agreed = true
            }
        )
        return
    }

    val state by model.state.collectAsStateWithLifecycle()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { it?.let(model::analyze) }
    BackHandler(state != UiState.Home) { model.reset() }
    Crossfade(state, label = "screen") { current ->
        when (current) {
            UiState.Home -> Home { picker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) }
            UiState.Loading -> Box(Modifier.fillMaxSize(), Alignment.Center) { CircularProgressIndicator() }
            is UiState.Failed -> Column(Modifier.fillMaxSize().padding(32.dp), Arrangement.Center, Alignment.CenterHorizontally) {
                Text(current.message)
                Button(onClick = model::reset) { Text("BACK") }
            }
            is UiState.Done -> Results(current.report, model)
        }
    }
}

@Composable
private fun ConsentDialog(
    termsAccepted: Boolean,
    usageAccepted: Boolean,
    onTermsChanged: (Boolean) -> Unit,
    onUsageChanged: (Boolean) -> Unit,
    onDecline: () -> Unit,
    onAccept: () -> Unit
) {
    AlertDialog(
        onDismissRequest = {},
        title = { Text("Terms and Usage Consent") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Decepticon APK Analysis reads an APK selected by you and displays metadata locally on this device. " +
                        "The app does not install or run the APK."
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = termsAccepted, onCheckedChange = onTermsChanged)
                    Text("I have read and agree to the Terms of Use.")
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = usageAccepted, onCheckedChange = onUsageChanged)
                    Text("I consent to selecting an APK for local analysis.")
                }
                Text(
                    "You can remove this consent at any time by clearing this app's storage.",
                    fontSize = 12.sp,
                    color = Color.Gray
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onAccept, enabled = termsAccepted && usageAccepted) {
                Text("ACCEPT")
            }
        },
        dismissButton = {
            TextButton(onClick = onDecline) { Text("DECLINE") }
        }
    )
}

@Composable
fun Results(report: Report, model: AnalyzerViewModel) {
    val clipboard = LocalClipboardManager.current
    var confirmDelete by rememberSaveable { mutableStateOf(false) }
    var deleting by rememberSaveable { mutableStateOf(false) }
    var deleteMessage by rememberSaveable { mutableStateOf<String?>(null) }

    Box(Modifier.fillMaxSize()) {
        LazyColumn(Modifier.fillMaxSize().safeDrawingPadding(), contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    report.icon?.let { Image(it.asImageBitmap(), null, Modifier.size(64.dp)) }
                    Text(report.name, fontSize = 24.sp, fontWeight = FontWeight.Black)
                }
            }
            item {
                Surface(
                    shape = CutCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, Purple.copy(alpha = .8f))
                ) {
                    Column(
                        Modifier.fillMaxWidth().padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("Risk report", color = Purple, fontWeight = FontWeight.Bold, fontSize = 18.sp)
                        Text(
                            "Heuristic manifest and readable-content review only—not an antivirus scan. " +
                                "Findings are not proof of malware, and no findings do not prove the APK is safe."
                        )
                        Text(report.contentScanSummary, fontSize = 12.sp, color = Color.LightGray)
                        if (report.risks.isEmpty()) {
                            Text("No reviewed risk indicators were found in the APK metadata.")
                        } else {
                            report.risks.forEach { finding ->
                                Text(finding.category, fontWeight = FontWeight.Bold)
                                Text(finding.details)
                            }
                        }
                        OutlinedButton(
                            onClick = { confirmDelete = true },
                            enabled = !deleting,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(if (deleting) "DELETING..." else "DELETE SELECTED ORIGINAL APK")
                        }
                        deleteMessage?.let { Text(it, color = Color.LightGray) }
                    }
                }
            }
            items(report.sections) { (title, rows) ->
                var open by rememberSaveable { mutableStateOf(title == "Overview") }
                Surface(shape = CutCornerShape(14.dp), color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, Purple.copy(alpha = .6f))) {
                    Column(Modifier.fillMaxWidth().animateContentSize()) {
                        Text("$title (${rows.size})", Modifier.fillMaxWidth().clickable { open = !open }.padding(16.dp),
                            color = Purple, fontWeight = FontWeight.Bold)
                        if (open) Column(Modifier.padding(start = 16.dp, end = 8.dp, bottom = 12.dp)) {
                            if (rows.isEmpty()) Text("None declared or not detected")
                            rows.forEach { (label, value) ->
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f).padding(vertical = 6.dp)) {
                                        Text(label, fontSize = 12.sp, color = Color.Gray)
                                        Text(value)
                                    }
                                    TextButton(onClick = { clipboard.setText(AnnotatedString(value)) }) { Text("COPY") }
                                }
                            }
                        }
                    }
                }
            }
            item { Text("Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.\nCreated with Claude. Design by ChatGPT.", fontSize = 12.sp, color = Color.Gray) }
        }

        if (confirmDelete) {
            AlertDialog(
                onDismissRequest = { confirmDelete = false },
                title = { Text("Delete original APK?") },
                text = {
                    Text(
                        "This will ask the selected file provider to permanently delete the original APK. " +
                            "The app's temporary analysis copy is already removed. This cannot be undone."
                    )
                },
                confirmButton = {
                    TextButton(onClick = {
                        confirmDelete = false
                        deleting = true
                        model.deleteOriginal(report.sourceUri) { result ->
                            deleting = false
                            deleteMessage = result.fold(
                                { "Original selected file deleted." },
                                { "Could not delete the original APK: ${it.message ?: "the file provider refused the request."}" }
                            )
                        }
                    }) { Text("DELETE", color = Color.Red) }
                },
                dismissButton = {
                    TextButton(onClick = { confirmDelete = false }) { Text("CANCEL") }
                }
            )
        }
    }
}
