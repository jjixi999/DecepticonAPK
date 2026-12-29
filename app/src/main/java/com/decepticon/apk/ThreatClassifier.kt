// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

internal object ThreatClassifier {
    fun fromStaticFindings(findings: List<RiskFinding>): ThreatClassification =
        fromReviewSignalCount(findings.count { !it.category.startsWith("EICAR antivirus test signature") })

    fun fromReputation(
        findings: List<RiskFinding>,
        reputation: ReputationResult
    ): ThreatClassification {
        val staticClassification = fromStaticFindings(findings)
        return when (reputation) {
            is ReputationResult.Found -> when {
                reputation.malicious >= 5 -> ThreatClassification.MALICIOUS
                reputation.malicious >= 2 -> ThreatClassification.HIGH_RISK
                reputation.malicious == 1 || reputation.suspicious > 0 -> ThreatClassification.MEDIUM_RISK
                reputation.totalEngines >= 10 && staticClassification == ThreatClassification.INCONCLUSIVE ->
                    ThreatClassification.SAFE
                else -> staticClassification
            }
            else -> staticClassification
        }
    }

    private fun fromReviewSignalCount(count: Int): ThreatClassification = when {
        count == 0 -> ThreatClassification.INCONCLUSIVE
        count == 1 -> ThreatClassification.LOW_RISK
        else -> ThreatClassification.MEDIUM_RISK
    }
}
