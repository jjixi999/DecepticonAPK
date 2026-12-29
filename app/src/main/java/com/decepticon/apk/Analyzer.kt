// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import android.app.Application
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow

data class Report(val name: String, val icon: Bitmap?, val sections: List<Pair<String, List<Pair<String, String>>>>)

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
            @Suppress("DEPRECATION")
            val code = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
            val signers = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else null
            fun list(items: List<String>) = items.mapIndexed { i, s -> "${i + 1}" to s }
            return Report(name, icon, listOf(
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

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun android(api: Int): String {
        val names = mapOf(21 to "5.0", 22 to "5.1", 23 to "6.0", 24 to "7.0", 25 to "7.1", 26 to "8.0", 27 to "8.1",
            28 to "9", 29 to "10", 30 to "11", 31 to "12", 32 to "12L", 33 to "13", 34 to "14", 35 to "15", 36 to "16")
        return "API $api (${names[api]?.let { "Android $it" } ?: "version name unavailable"})"
    }
}
