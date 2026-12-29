// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import android.graphics.Bitmap
import android.net.Uri

data class RiskFinding(val category: String, val details: String)

enum class ThreatClassification {
    SAFE,
    LOW_RISK,
    MEDIUM_RISK,
    HIGH_RISK,
    MALICIOUS,
    INCONCLUSIVE
}

data class ScanReport(
    val appName: String,
    val fileName: String,
    val packageName: String,
    val version: String,
    val fileSizeBytes: Long,
    val sha256: String,
    val certificateDetails: List<Pair<String, String>>,
    val icon: Bitmap?,
    val sourceUri: Uri,
    val findings: List<RiskFinding>,
    val contentScanSummary: String,
    val stages: List<Pair<String, String>>,
    val sections: List<Pair<String, List<Pair<String, String>>>>,
    val durationMillis: Long,
    val coverageComplete: Boolean,
    val classification: ThreatClassification
)

sealed interface ReputationResult {
    data object NotChecked : ReputationResult
    data object Checking : ReputationResult
    data object NoRecord : ReputationResult
    data class ServiceError(val message: String) : ReputationResult
    data class Found(
        val malicious: Int,
        val suspicious: Int,
        val harmless: Int,
        val undetected: Int,
        val totalEngines: Int,
        val detections: List<Pair<String, String>>
    ) : ReputationResult
}

data class UiScanResult(
    val report: ScanReport,
    val reputation: ReputationResult = ReputationResult.NotChecked
)
