// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import android.app.Application
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow

sealed interface UiState {
    data object Home : UiState
    data class Scanning(val stage: String, val progress: Float) : UiState
    data class Done(val result: UiScanResult) : UiState
    data class Failed(val message: String) : UiState
}

class AnalyzerViewModel(app: Application) : AndroidViewModel(app) {
    private companion object {
        const val MAX_APK_BYTES = 256L * 1024 * 1024
        const val MAX_ARCHIVE_ENTRIES = 4096
        const val MAX_ENTRY_NAME_LENGTH = 180
    }

    val state = MutableStateFlow<UiState>(UiState.Home)
    private var job: Job? = null

    private fun progress(stage: String, value: Float) {
        state.value = UiState.Scanning(stage, value.coerceIn(0f, 1f))
    }

    fun reset() { job?.cancel(); state.value = UiState.Home }

    fun analyze(uri: Uri) {
        job?.cancel()
        state.value = UiState.Scanning("Preparing APK", 0f)
        job = viewModelScope.launch {
            try {
                val report = withContext(Dispatchers.IO) { read(uri) }
                state.value = UiState.Done(UiScanResult(report))
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                state.value = UiState.Failed(error.message ?: "The file could not be analyzed.")
            }
        }
    }

    fun checkHashReputation(report: ScanReport, apiKey: String) {
        state.value = UiState.Done(UiScanResult(report, ReputationResult.Checking))
        viewModelScope.launch {
            val reputation = try {
                withContext(Dispatchers.IO) {
                    VirusTotalClient.lookupSha256(report.sha256, apiKey)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                ReputationResult.ServiceError(error.message ?: "Threat-intelligence lookup failed.")
            }
            val classification = ThreatClassifier.fromReputation(report.findings, reputation)
            val updatedReport = report.copy(
                classification = classification,
                stages = report.stages.map { (name, status) ->
                    if (name == "Threat-intelligence hash lookup") name to reputationStatus(reputation)
                    else name to status
                },
                sections = report.sections.map { (section, rows) ->
                    section to rows.map { (label, value) ->
                        when {
                            section == "Detection coverage" && label == "Online hash reputation" ->
                                label to reputationStatus(reputation)
                            section == "Scan report" && label == "Threat classification" ->
                                label to classification.name
                            else -> label to value
                        }
                    }
                }
            )
            state.value = UiState.Done(
                UiScanResult(updatedReport, reputation)
            )
        }
    }

    private fun reputationStatus(reputation: ReputationResult): String = when (reputation) {
        ReputationResult.NotChecked -> "Not checked"
        ReputationResult.Checking -> "In progress"
        ReputationResult.NoRecord -> "No record; inconclusive"
        is ReputationResult.ServiceError -> "Lookup failed: ${reputation.message}"
        is ReputationResult.Found ->
            "VirusTotal: ${reputation.malicious} malicious, ${reputation.suspicious} suspicious of ${reputation.totalEngines} reported engines"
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

    private suspend fun read(uri: Uri): ScanReport {
        val context = getApplication<Application>()
        val file = File.createTempFile("scan", ".apk", context.cacheDir)
        val startedAt = System.nanoTime()
        try {
            val (fileName, advertisedSize) = documentMetadata(uri)
            require(advertisedSize == null || advertisedSize <= MAX_APK_BYTES) {
                "APK exceeds the ${MAX_APK_BYTES / (1024 * 1024)} MB scan limit."
            }
            progress("Copying and hashing APK", 0.05f)
            val sha = MessageDigest.getInstance("SHA-256")
            val input = context.contentResolver.openInputStream(uri) ?: error("The file could not be opened.")
            var bytesCopied = 0L
            var nextProgressBytes = 4L * 1024 * 1024
            input.use { source ->
                file.outputStream().use { out ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val n = source.read(buffer)
                        if (n < 0) break
                        bytesCopied += n
                        require(bytesCopied <= MAX_APK_BYTES) {
                            "APK exceeds the ${MAX_APK_BYTES / (1024 * 1024)} MB scan limit."
                        }
                        out.write(buffer, 0, n)
                        sha.update(buffer, 0, n)
                        if (bytesCopied >= nextProgressBytes) {
                            val fraction = if (advertisedSize != null && advertisedSize > 0) {
                                (bytesCopied.toFloat() / advertisedSize).coerceIn(0f, 1f)
                            } else {
                                (bytesCopied.toFloat() / MAX_APK_BYTES).coerceIn(0f, 1f)
                            }
                            progress("Copying and hashing APK", 0.05f + fraction * 0.15f)
                            nextProgressBytes += 4L * 1024 * 1024
                        }
                    }
                }
            }
            val sha256 = hex(sha.digest())
            progress("Reading manifest and signing metadata", 0.25f)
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
            progress("Inspecting archive and embedded code", 0.5f)
            val embedded = mutableListOf<String>()
            var candidateContentFiles = 0
            val abis = ZipFile(file).use { zip ->
                val entries = zip.entries()
                val foundAbis = linkedSetOf<String>()
                var count = 0
                while (entries.hasMoreElements()) {
                    currentCoroutineContext().ensureActive()
                    require(count++ < MAX_ARCHIVE_ENTRIES) {
                        "APK contains too many archive entries for safe analysis."
                    }
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val path = entry.name
                    val parts = path.split('/')
                    if (parts.size > 2 && parts[0] == "lib") foundAbis += parts[1]
                    if (isEmbeddedPayload(path)) embedded += path.take(MAX_ENTRY_NAME_LENGTH)
                    if (HeuristicAnalysisEngine.isCandidate(path)) candidateContentFiles++
                }
                foundAbis.toList()
            }
            progress("Analyzing permissions and components", 0.65f)
            val manifestFindings = PermissionAnalyzer.analyze(info)
            progress("Scanning DEX and readable archive content", 0.75f)
            val contentScan = HeuristicAnalysisEngine.scan(file, candidateContentFiles) { scanned, total ->
                progress(
                    "Scanning DEX and readable archive content ($scanned files)",
                    0.75f + scanned.toFloat() / total.coerceAtLeast(1) * 0.15f
                )
            }
            progress("Generating security report", 0.95f)
            @Suppress("DEPRECATION")
            val code = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
            val signers = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else null
            fun list(items: List<String>) = items.mapIndexed { i, s -> "${i + 1}" to s }
            val certificateDetails = certificateDetails(signers.orEmpty())
            val suspiciousPayloads = embedded.filter(::isSuspiciousEmbeddedPayload)
            val risks = manifestFindings + contentScan.findings +
                suspiciousPayloads.take(20).takeIf { it.isNotEmpty() }?.let {
                    listOf(RiskFinding(
                        "Embedded executable-like files",
                        "Review these nested or script payloads; their presence alone does not mean they are malicious: ${it.joinToString()}"
                    ))
                }.orEmpty()
            val duration = (System.nanoTime() - startedAt) / 1_000_000
            val findingsClassification = ThreatClassifier.fromStaticFindings(risks)
            val sections = listOf(
                "Overview" to listOf(
                    "Application name" to name,
                    "APK filename" to fileName,
                    "Package name" to info.packageName,
                    "Version name" to (info.versionName ?: "Unavailable"),
                    "Version code" to code.toString(),
                    "File size" to "%.2f MB (%d bytes)".format(file.length() / 1048576.0, file.length()),
                    "Total declared permissions" to info.requestedPermissions.orEmpty().size.toString(),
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
                "Signing certificate" to certificateDetails,
                "File hashes" to listOf("SHA-256" to sha256),
                "Embedded files" to list(embedded.take(100)),
                "URLs found in scanned text" to list(contentScan.urls),
                "Detection coverage" to listOf(
                    "Local malware signature database" to "Not configured; no local malware corpus is bundled.",
                    "YARA rules" to "Not available in this build.",
                    "Online hash reputation" to "Not checked. Optional VirusTotal lookup sends the SHA-256 only after confirmation."
                ),
                "Scan report" to listOf(
                    "Threat classification" to findingsClassification.name,
                    "Scan duration" to "$duration ms",
                    "Coverage status" to if (contentScan.complete) "Within configured limits" else "Partial; limits reached"
                )
            )
            return ScanReport(
                appName = name,
                fileName = fileName,
                packageName = info.packageName,
                version = info.versionName ?: "Unavailable",
                fileSizeBytes = file.length(),
                sha256 = sha256,
                certificateDetails = certificateDetails,
                icon = icon,
                sourceUri = uri,
                findings = risks,
                contentScanSummary = contentScan.summary,
                stages = listOf(
                    "APK file and SHA-256" to "Complete",
                    "Manifest and package metadata" to "Complete",
                    "Permissions and components" to "Complete",
                    "Readable DEX/resources" to if (contentScan.complete) "Complete within scan limits" else "Partial; limits reached",
                    "Local malware signatures" to "Not configured",
                    "YARA" to "Unavailable",
                    "Threat-intelligence hash lookup" to "Not checked"
                ),
                sections = sections,
                durationMillis = duration,
                coverageComplete = contentScan.complete,
                classification = findingsClassification
            )
        } finally { file.delete() }
    }

    private fun isEmbeddedPayload(path: String): Boolean {
        val normalized = path.lowercase()
        return listOf(".apk", ".dex", ".jar", ".so", ".sh", ".bin").any(normalized::endsWith)
    }

    private fun isSuspiciousEmbeddedPayload(path: String): Boolean {
        val normalized = path.lowercase()
        return listOf(".apk", ".jar", ".sh").any(normalized::endsWith)
    }

    private fun documentMetadata(uri: Uri): Pair<String, Long?> {
        val resolver = getApplication<Application>().contentResolver
        resolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
            null,
            null,
            null
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                val name = if (nameIndex >= 0) cursor.getString(nameIndex) else null
                val size = if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) cursor.getLong(sizeIndex) else null
                return (name?.takeIf(String::isNotBlank)?.take(255)
                    ?: uri.lastPathSegment?.substringAfterLast('/')?.takeIf(String::isNotBlank)
                    ?: "selected.apk") to size
            }
        }
        return (uri.lastPathSegment?.substringAfterLast('/')?.takeIf(String::isNotBlank) ?: "selected.apk") to null
    }

    private fun certificateDetails(signers: Array<out android.content.pm.Signature>): List<Pair<String, String>> {
        if (signers.isEmpty()) return listOf("Signing certificate" to "Unavailable")
        return signers.mapIndexed { index, signature ->
            val bytes = signature.toByteArray()
            val fingerprint = hex(MessageDigest.getInstance("SHA-256").digest(bytes))
            val certificate = runCatching {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
            }.getOrNull()
            val suffix = if (index == 0) "" else " (${index + 1})"
            listOf(
                "Certificate SHA-256$suffix" to fingerprint,
                "Certificate subject$suffix" to (certificate?.subjectX500Principal?.name ?: "Unavailable"),
                "Certificate issuer$suffix" to (certificate?.issuerX500Principal?.name ?: "Unavailable"),
                "Certificate validity$suffix" to (
                    certificate?.let { "${it.notBefore} to ${it.notAfter}" } ?: "Unavailable"
                )
            )
        }.flatten()
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun android(api: Int): String {
        val names = mapOf(21 to "5.0", 22 to "5.1", 23 to "6.0", 24 to "7.0", 25 to "7.1", 26 to "8.0", 27 to "8.1",
            28 to "9", 29 to "10", 30 to "11", 31 to "12", 32 to "12L", 33 to "13", 34 to "14", 35 to "15", 36 to "16")
        return "API $api (${names[api]?.let { "Android $it" } ?: "version name unavailable"})"
    }
}
