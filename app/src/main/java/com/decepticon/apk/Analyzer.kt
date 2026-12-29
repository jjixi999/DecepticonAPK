// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import android.app.Application
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow

data class RiskFinding(val category: String, val details: String)

data class Report(
    val name: String,
    val icon: Bitmap?,
    val sourceUri: Uri,
    val risks: List<RiskFinding>,
    val contentScanSummary: String,
    val sections: List<Pair<String, List<Pair<String, String>>>>
)

private data class ContentScanResult(
    val findings: List<RiskFinding>,
    val summary: String
)

sealed interface UiState {
    data object Home : UiState
    data object Loading : UiState
    data class Done(val report: Report) : UiState
    data class Failed(val message: String) : UiState
}

class AnalyzerViewModel(app: Application) : AndroidViewModel(app) {
    val state = MutableStateFlow<UiState>(UiState.Home)
    private var job: Job? = null

    fun reset() { job?.cancel(); state.value = UiState.Home }

    fun analyze(uri: Uri) {
        job?.cancel()
        state.value = UiState.Loading
        job = viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching<UiState> { UiState.Done(read(uri)) }.getOrElse {
                    UiState.Failed(it.message ?: "The file could not be read.")
                }
            }
            state.value = result
        }
    }

    fun deleteOriginal(uri: Uri, onComplete: (Result<Unit>) -> Unit) {
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val context = getApplication<Application>()
                    val resolver = context.contentResolver
                    val deleted = if (DocumentsContract.isDocumentUri(context, uri)) {
                        DocumentsContract.deleteDocument(resolver, uri)
                    } else {
                        resolver.delete(uri, null, null) > 0
                    }
                    check(deleted) { "The selected file provider did not delete the APK." }
                }
            }
            onComplete(result)
        }
    }

    private fun CoroutineScope.read(uri: Uri): Report {
        val context = getApplication<Application>()
        val file = File.createTempFile("scan", ".apk", context.cacheDir)
        try {
            val sha = MessageDigest.getInstance("SHA-256")
            val input = context.contentResolver.openInputStream(uri) ?: error("The file could not be opened.")
            input.use { source ->
                file.outputStream().use { out ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        ensureActive()
                        val n = source.read(buffer)
                        if (n < 0) break
                        out.write(buffer, 0, n)
                        sha.update(buffer, 0, n)
                    }
                }
            }
            val pm = context.packageManager
            var flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
            if (Build.VERSION.SDK_INT >= 28) flags = flags or PackageManager.GET_SIGNING_CERTIFICATES
            @Suppress("DEPRECATION")
            val info: PackageInfo = pm.getPackageArchiveInfo(file.path, flags)
                ?: error("Not a readable APK. It may be corrupted, a split APK, or unsupported on this Android version.")
            val app = info.applicationInfo ?: error("No application metadata found.")
            app.sourceDir = file.path
            app.publicSourceDir = file.path
            val name = app.loadLabel(pm).toString()
            val icon = runCatching { app.loadIcon(pm).toBitmap(144, 144) }.getOrNull()
            val abis = ZipFile(file).use { zip ->
                zip.entries().asSequence().map { it.name.split('/') }
                    .filter { it.size > 2 && it[0] == "lib" }.map { it[1] }.distinct().toList()
            }
            val contentScan = scanContent(file)
            @Suppress("DEPRECATION")
            val code = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
            val signers = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else null
            fun list(items: List<String>) = items.mapIndexed { i, s -> "${i + 1}" to s }
            return Report(name, icon, uri, riskFindings(info) + contentScan.findings, contentScan.summary, listOf(
                "Overview" to listOf(
                    "Application name" to name,
                    "Package name" to info.packageName,
                    "Version name" to (info.versionName ?: "Unavailable"),
                    "Version code" to code.toString(),
                    "File size" to "%.2f MB (%d bytes)".format(file.length() / 1048576.0, file.length()),
                    "Native architectures" to abis.joinToString().ifEmpty { "Not detected" }
                ),
                "SDK levels (declared)" to listOf(
                    "Minimum SDK" to android(app.minSdkVersion),
                    "Target SDK" to android(app.targetSdkVersion)
                ),
                "Permissions" to list(info.requestedPermissions?.toList().orEmpty()),
                "Activities" to list(info.activities?.map { it.name }.orEmpty()),
                "Services" to list(info.services?.map { it.name }.orEmpty()),
                "Receivers" to list(info.receivers?.map { it.name }.orEmpty()),
                "Providers" to list(info.providers?.map { it.name }.orEmpty()),
                "Signature and hashes" to listOf("File SHA-256" to hex(sha.digest())) +
                    signers.orEmpty().map { "Certificate SHA-256" to hex(MessageDigest.getInstance("SHA-256").digest(it.toByteArray())) }
                        .ifEmpty { listOf("Certificate SHA-256" to "Unavailable") }
            ))
        } finally { file.delete() }
    }

    private fun CoroutineScope.scanContent(file: File): ContentScanResult {
        val codeIndicators = listOf(
            "Process execution" to listOf("Ljava/lang/Runtime;->exec", "Ljava/lang/ProcessBuilder;"),
            "Dynamic code loading" to listOf(
                "Ldalvik/system/DexClassLoader;",
                "Ldalvik/system/PathClassLoader;",
                "Ldalvik/system/InMemoryDexClassLoader;"
            ),
            "SMS sending APIs" to listOf("Landroid/telephony/SmsManager;", "sendTextMessage"),
            "Accessibility service code" to listOf("Landroid/accessibilityservice/AccessibilityService;"),
            "WebView JavaScript bridge" to listOf("addJavascriptInterface"),
            "Native library loading" to listOf("Ljava/lang/System;->loadLibrary")
        )
        val secretPatterns = listOf(
            "AWS access key" to Regex("AKIA[0-9A-Z]{16}"),
            "Private-key header" to Regex("-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            "Possible hard-coded credential" to Regex(
                "(?i)(api[_-]?key|secret|password|token)\\s*[:=]\\s*[\"'][^\"'\\s]{12,}[\"']"
            )
        )
        val matches = linkedMapOf<String, MutableSet<String>>()
        var scannedFiles = 0
        var scannedBytes = 0
        var incomplete = false
        val maxEntries = 4096
        val maxFiles = 256
        val maxFileBytes = 1024 * 1024
        val maxTotalBytes = 16 * 1024 * 1024

        ZipFile(file).use { zip ->
            val entries = zip.entries()
            var entryCount = 0
            while (entries.hasMoreElements()) {
                ensureActive()
                if (entryCount++ >= maxEntries) {
                    incomplete = true
                    break
                }
                val entry = entries.nextElement()
                if (entry.isDirectory || !isContentScanCandidate(entry.name)) continue
                if (scannedFiles >= maxFiles || scannedBytes >= maxTotalBytes) {
                    incomplete = true
                    break
                }
                val limit = minOf(maxFileBytes, maxTotalBytes - scannedBytes)
                val output = ByteArrayOutputStream(minOf(limit, 16 * 1024))
                var entryBytes = 0
                zip.getInputStream(entry).use { input ->
                    val buffer = ByteArray(8192)
                    while (entryBytes <= limit) {
                        ensureActive()
                        val readLimit = minOf(buffer.size, limit + 1 - entryBytes)
                        val count = input.read(buffer, 0, readLimit)
                        if (count <= 0) break
                        val accepted = minOf(count, limit - entryBytes)
                        if (accepted > 0) output.write(buffer, 0, accepted)
                        entryBytes += count
                    }
                }
                scannedFiles++
                scannedBytes += minOf(entryBytes, limit)
                if (entryBytes > limit || entry.size > limit) incomplete = true
                val text = output.toByteArray().toString(Charsets.ISO_8859_1)
                codeIndicators.forEach { (label, needles) ->
                    if (needles.any { text.contains(it, ignoreCase = true) }) {
                        matches.getOrPut(label) { linkedSetOf() }.add(entry.name)
                    }
                }
                secretPatterns.forEach { (label, pattern) ->
                    if (pattern.containsMatchIn(text)) {
                        matches.getOrPut(label) { linkedSetOf() }.add(entry.name)
                    }
                }
            }
        }

        val findings = matches.map { (label, paths) ->
            val shownPaths = paths.take(5).joinToString()
            val more = if (paths.size > 5) " and ${paths.size - 5} more file(s)" else ""
            val detail = when (label) {
                "AWS access key", "Private-key header", "Possible hard-coded credential" ->
                    "A possible $label pattern was found in $shownPaths$more. The matching value is hidden; verify whether it is a real secret."
                else ->
                    "$label references were found in $shownPaths$more. This capability may be legitimate; review its context."
            }
            RiskFinding("APK content: $label", detail)
        }
        val completion = if (incomplete) {
            "Partial scan: size or archive-entry safety limits were reached."
        } else {
            "Scan completed within the app's content limits."
        }
        return ContentScanResult(
            findings,
            "Inspected $scannedFiles APK code/resource file(s), $scannedBytes bytes. $completion"
        )
    }

    private fun isContentScanCandidate(name: String): Boolean {
        val path = name.lowercase()
        return path.endsWith(".dex") || listOf(
            ".xml", ".json", ".properties", ".txt", ".js", ".html", ".htm",
            ".yml", ".yaml", ".cfg", ".conf", ".pem", ".key"
        ).any(path::endsWith)
    }

    private fun riskFindings(info: PackageInfo): List<RiskFinding> {
        val reviewedPermissions = setOf(
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.CALL_PHONE",
            "android.permission.CAMERA",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.QUERY_ALL_PACKAGES",
            "android.permission.READ_CALL_LOG",
            "android.permission.READ_CONTACTS",
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_MMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.RECEIVE_WAP_PUSH",
            "android.permission.RECORD_AUDIO",
            "android.permission.REQUEST_DELETE_PACKAGES",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SEND_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.WRITE_CONTACTS",
            "android.permission.WRITE_SETTINGS"
        )
        val findings = mutableListOf<RiskFinding>()
        val permissions = info.requestedPermissions.orEmpty().toSet()
        val declared = permissions.intersect(reviewedPermissions).sorted()
        if (declared.isNotEmpty()) {
            findings += RiskFinding(
                "Sensitive or powerful permissions",
                "Review why the APK requests: ${declared.joinToString()}"
            )
        }
        if ("android.permission.RECEIVE_BOOT_COMPLETED" in permissions) {
            findings += RiskFinding(
                "Starts at device boot",
                "The APK requests permission to receive a broadcast when the device starts."
            )
        }

        val accessibilityServices = info.services.orEmpty()
            .filter { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }
            .map { it.name }
        if (accessibilityServices.isNotEmpty()) {
            findings += RiskFinding(
                "Accessibility service",
                "The APK declares services that may observe or interact with the screen: ${accessibilityServices.joinToString()}"
            )
        }

        val exportedComponents = buildList {
            info.activities.orEmpty().filter { it.exported }.forEach { add("activity ${it.name}") }
            info.services.orEmpty().filter { it.exported }.forEach { add("service ${it.name}") }
            info.receivers.orEmpty().filter { it.exported }.forEach { add("receiver ${it.name}") }
            info.providers.orEmpty().filter { it.exported }.forEach { add("provider ${it.name}") }
        }
        if (exportedComponents.isNotEmpty()) {
            findings += RiskFinding(
                "Externally accessible components",
                "Review whether other apps should be able to interact with: ${exportedComponents.joinToString()}"
            )
        }

        return findings
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun android(api: Int): String {
        val names = mapOf(21 to "5.0", 22 to "5.1", 23 to "6.0", 24 to "7.0", 25 to "7.1", 26 to "8.0", 27 to "8.1",
            28 to "9", 29 to "10", 30 to "11", 31 to "12", 32 to "12L", 33 to "13", 34 to "14", 35 to "15", 36 to "16")
        return "API $api (${names[api]?.let { "Android $it" } ?: "version name unavailable"})"
    }
}
