// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipFile
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

internal data class ContentScanResult(
    val findings: List<RiskFinding>,
    val summary: String,
    val urls: List<String>,
    val complete: Boolean
)

internal object HeuristicAnalysisEngine {
    private const val MAX_ARCHIVE_ENTRIES = 4096
    private const val MAX_ENTRY_NAME_LENGTH = 180
    private const val MAX_REPORTED_URLS = 20
    private const val MAX_URL_LENGTH = 300
    private const val MAX_FILES = 256
    private const val MAX_FILE_BYTES = 4 * 1024 * 1024
    private const val MAX_TOTAL_BYTES = 32 * 1024 * 1024
    private val urlPattern = Regex("https?://[^\\s\\\"'<>]{1,300}", RegexOption.IGNORE_CASE)
    private val obfuscatedClassPattern = Regex("\\bL(?:[A-Za-z0-9_$]{1,2}/)*[A-Za-z0-9_$]{1,2};")
    private val ransomwareTerms = Regex(
        "(?i)ransom|decrypt your files|files have been encrypted|bitcoin payment|pay to recover"
    )
    private val eicarTestSignature =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"
    private val codeIndicators = listOf(
        "Process execution" to listOf("Ljava/lang/Runtime;->exec", "Ljava/lang/ProcessBuilder;"),
        "Dynamic code loading" to listOf(
            "Ldalvik/system/DexClassLoader;",
            "Ldalvik/system/PathClassLoader;",
            "Ldalvik/system/InMemoryDexClassLoader;"
        ),
        "SMS sending APIs" to listOf("Landroid/telephony/SmsManager;", "sendTextMessage"),
        "Accessibility service code" to listOf("Landroid/accessibilityservice/AccessibilityService;"),
        "WebView JavaScript bridge" to listOf("addJavascriptInterface"),
        "Native library loading" to listOf("Ljava/lang/System;->loadLibrary"),
        "Crypto API references (review context)" to listOf("Ljavax/crypto/Cipher;", "Ljava/security/MessageDigest;"),
        "Reflection API references (review context)" to listOf("Ljava/lang/reflect/Method;", "Ljava/lang/Class;->forName")
    )
    private val secretPatterns = listOf(
        "AWS access key" to Regex("AKIA[0-9A-Z]{16}"),
        "Private-key header" to Regex("-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "Possible hard-coded credential" to Regex(
            "(?i)(api[_-]?key|secret|password|token)\\s*[:=]\\s*[\"'][^\"'\\s]{12,}[\"']"
        )
    )

    suspend fun scan(
        file: File,
        candidateFileCount: Int,
        onFileProgress: (Int, Int) -> Unit
    ): ContentScanResult {
        val matches = linkedMapOf<String, MutableSet<String>>()
        val urls = linkedSetOf<String>()
        var scannedFiles = 0
        var scannedBytes = 0
        var incomplete = false
        var archiveEntriesSeen = 0

        ZipFile(file).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                currentCoroutineContext().ensureActive()
                if (archiveEntriesSeen++ >= MAX_ARCHIVE_ENTRIES) {
                    incomplete = true
                    break
                }
                val entry = entries.nextElement()
                if (entry.isDirectory || !isCandidate(entry.name)) continue
                if (scannedFiles >= MAX_FILES || scannedBytes >= MAX_TOTAL_BYTES) {
                    incomplete = true
                    break
                }
                val byteLimit = minOf(MAX_FILE_BYTES, MAX_TOTAL_BYTES - scannedBytes)
                val output = ByteArrayOutputStream(minOf(byteLimit, 16 * 1024))
                var entryBytes = 0
                zip.getInputStream(entry).use { input ->
                    val buffer = ByteArray(8192)
                    while (entryBytes <= byteLimit) {
                        currentCoroutineContext().ensureActive()
                        val readLimit = minOf(buffer.size, byteLimit + 1 - entryBytes)
                        val count = input.read(buffer, 0, readLimit)
                        if (count <= 0) break
                        val accepted = minOf(count, byteLimit - entryBytes)
                        if (accepted > 0) output.write(buffer, 0, accepted)
                        entryBytes += count
                    }
                }
                scannedFiles++
                scannedBytes += minOf(entryBytes, byteLimit)
                if (entryBytes > byteLimit || entry.size > byteLimit) incomplete = true
                val text = output.toByteArray().toString(Charsets.ISO_8859_1)
                urlPattern.findAll(text).take(MAX_REPORTED_URLS).forEach { match ->
                    urls += match.value.take(MAX_URL_LENGTH)
                }
                if (entry.name.endsWith(".dex", ignoreCase = true)) {
                    val classNames = obfuscatedClassPattern.findAll(text).map { it.value }.toSet()
                    if (classNames.size >= 20) {
                        addMatch(matches, "Potentially obfuscated class names", entry.name)
                    }
                }
                if (ransomwareTerms.containsMatchIn(text) &&
                    text.contains("javax/crypto", ignoreCase = true)
                ) {
                    addMatch(matches, "Possible ransomware-related strings with cryptography APIs", entry.name)
                }
                codeIndicators.forEach { (label, needles) ->
                    if (needles.any { text.contains(it, ignoreCase = true) }) addMatch(matches, label, entry.name)
                }
                secretPatterns.forEach { (label, pattern) ->
                    if (pattern.containsMatchIn(text)) addMatch(matches, label, entry.name)
                }
                if (text.contains(eicarTestSignature)) {
                    addMatch(matches, "EICAR antivirus test signature (not malware)", entry.name)
                }
                onFileProgress(scannedFiles, candidateFileCount.coerceAtMost(MAX_FILES).coerceAtLeast(1))
            }
        }

        val findings = matches.map { (label, paths) ->
            val shownPaths = paths.take(5).joinToString()
            val more = if (paths.size > 5) " and ${paths.size - 5} more file(s)" else ""
            val details = when {
                label.startsWith("EICAR") ->
                    "The standard EICAR antivirus test string was found in $shownPaths$more. It is a harmless scanner test pattern, not malware."
                label in setOf("AWS access key", "Private-key header", "Possible hard-coded credential") ->
                "A possible $label pattern was found in $shownPaths$more. The matching value is hidden; verify whether it is a real secret."
                else -> "$label references were found in $shownPaths$more. This capability may be legitimate; review its context."
            }
            RiskFinding("APK content: $label", details)
        }
        val completion = if (incomplete) {
            "Partial scan: size or archive-entry safety limits were reached."
        } else {
            "Scan completed within the app's content limits."
        }
        return ContentScanResult(
            findings = findings,
            summary = "Inspected $scannedFiles APK code/resource file(s), $scannedBytes bytes. $completion",
            urls = urls.take(MAX_REPORTED_URLS),
            complete = !incomplete
        )
    }

    fun isCandidate(name: String): Boolean {
        val path = name.lowercase()
        return path.endsWith(".dex") || listOf(
            ".xml", ".json", ".properties", ".txt", ".js", ".html", ".htm",
            ".yml", ".yaml", ".cfg", ".conf", ".pem", ".key", ".so", ".jar"
        ).any(path::endsWith)
    }

    private fun addMatch(matches: MutableMap<String, MutableSet<String>>, label: String, path: String) {
        matches.getOrPut(label) { linkedSetOf() }.add(path.take(MAX_ENTRY_NAME_LENGTH))
    }
}
