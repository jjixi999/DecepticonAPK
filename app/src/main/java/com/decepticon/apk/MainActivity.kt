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
import androidx.compose.ui.text.input.PasswordVisualTransformation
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
            preferences.getBoolean("terms_accepted_v2", false) &&
                preferences.getBoolean("usage_accepted_v2", false)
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
                    .putBoolean("terms_accepted_v2", true)
                    .putBoolean("usage_accepted_v2", true)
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
            is UiState.Scanning -> Column(
                Modifier.fillMaxSize().padding(32.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(current.stage, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(16.dp))
                LinearProgressIndicator(progress = current.progress, modifier = Modifier.fillMaxWidth())
                Text("${(current.progress * 100).toInt()}%", Modifier.padding(top = 8.dp), color = Color.LightGray)
            }
            is UiState.Failed -> Column(Modifier.fillMaxSize().padding(32.dp), Arrangement.Center, Alignment.CenterHorizontally) {
                Text(current.message)
                Button(onClick = model::reset) { Text("BACK") }
            }
            is UiState.Done -> Results(current.result, model)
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
                    "Selected APKs are analyzed locally and never installed or executed. " +
                        "A separate optional VirusTotal lookup sends only the APK's SHA-256 hash after you confirm; " +
                        "the APK file itself is never uploaded."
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
fun Results(result: UiScanResult, model: AnalyzerViewModel) {
    val report = result.report
    val clipboard = LocalClipboardManager.current
    var confirmDelete by rememberSaveable { mutableStateOf(false) }
    var deleting by rememberSaveable { mutableStateOf(false) }
    var deleteMessage by rememberSaveable { mutableStateOf<String?>(null) }
    var showReputationDialog by rememberSaveable { mutableStateOf(false) }
    var apiKey by remember { mutableStateOf("") }
    var shareHashConsent by rememberSaveable { mutableStateOf(false) }

    Box(Modifier.fillMaxSize()) {
        LazyColumn(Modifier.fillMaxSize().safeDrawingPadding(), contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    report.icon?.let { Image(it.asImageBitmap(), null, Modifier.size(64.dp)) }
                    Text(report.appName, fontSize = 24.sp, fontWeight = FontWeight.Black)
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
                            "Classification: ${report.classification.displayName()}. Static findings are review signals; " +
                                "only a multi-engine hash match can produce MALICIOUS."
                        )
                        Text(report.contentScanSummary, fontSize = 12.sp, color = Color.LightGray)
                        if (report.findings.isEmpty()) {
                            Text("No reviewed risk indicators were found in the APK metadata.")
                        } else {
                            report.findings.forEach { finding ->
                                Text(finding.category, fontWeight = FontWeight.Bold)
                                Text(finding.details)
                            }
                        }
                        ReputationSummary(result.reputation)
                        OutlinedButton(
                            onClick = { showReputationDialog = true },
                            enabled = result.reputation !is ReputationResult.Checking,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("CHECK SHA-256 WITH VIRUSTOTAL")
                        }
                        report.stages.forEach { (stage, status) ->
                            Text("$stage: $status", fontSize = 12.sp, color = Color.LightGray)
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

        if (showReputationDialog) {
            AlertDialog(
                onDismissRequest = {
                    showReputationDialog = false
                    apiKey = ""
                    shareHashConsent = false
                },
                title = { Text("Optional VirusTotal hash lookup") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "This sends only the APK SHA-256 (${report.sha256}) to VirusTotal with your API key. " +
                                "The APK, filename, and package contents are not sent. VirusTotal will see the request and your network address."
                        )
                        OutlinedTextField(
                            value = apiKey,
                            onValueChange = { apiKey = it },
                            label = { Text("VirusTotal API key") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation()
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = shareHashConsent,
                                onCheckedChange = { shareHashConsent = it }
                            )
                            Text("I agree to send this hash to VirusTotal.")
                        }
                        Text("The key is used for this request only and is not saved by the app.", fontSize = 12.sp)
                    }
                },
                confirmButton = {
                    TextButton(
                        enabled = apiKey.isNotBlank() && shareHashConsent,
                        onClick = {
                            showReputationDialog = false
                            model.checkHashReputation(report, apiKey)
                            apiKey = ""
                            shareHashConsent = false
                        }
                    ) { Text("LOOK UP HASH") }
                },
                dismissButton = {
                    TextButton(onClick = {
                        showReputationDialog = false
                        apiKey = ""
                        shareHashConsent = false
                    }) { Text("CANCEL") }
                }
            )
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

@Composable
private fun ReputationSummary(result: ReputationResult) {
    when (result) {
        ReputationResult.NotChecked -> Text(
            "Online reputation was not checked. Without a local signature corpus or online hash lookup, " +
                "this scan cannot verify whether the APK is known malware."
        )
        ReputationResult.Checking -> Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
            Text("Checking SHA-256 reputation…", Modifier.padding(start = 8.dp))
        }
        ReputationResult.NoRecord -> Text(
            "VirusTotal has no record for this hash. This is inconclusive, not a clean verdict."
        )
        is ReputationResult.ServiceError -> Text("VirusTotal lookup failed: ${result.message}")
        is ReputationResult.Found -> Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                "VirusTotal engines: ${result.malicious} malicious, ${result.suspicious} suspicious, " +
                    "${result.harmless} harmless, ${result.undetected} undetected (${result.totalEngines} reported). " +
                    "Vendor counts can include false positives; review the vendor report."
            )
            result.detections.forEach { (engine, name) ->
                Text("$engine: $name", fontSize = 12.sp, color = Color.LightGray)
            }
        }
    }
}

private fun ThreatClassification.displayName(): String = when (this) {
    ThreatClassification.SAFE -> "SAFE — no known detections from the checked source"
    ThreatClassification.LOW_RISK -> "LOW RISK — minor static indicators"
    ThreatClassification.MEDIUM_RISK -> "MEDIUM RISK — several review indicators or one engine detection"
    ThreatClassification.HIGH_RISK -> "HIGH RISK — multiple independent engine detections"
    ThreatClassification.MALICIOUS -> "MALICIOUS — strong multi-engine hash match"
    ThreatClassification.INCONCLUSIVE -> "INCONCLUSIVE — no trusted malware reputation result"
}
