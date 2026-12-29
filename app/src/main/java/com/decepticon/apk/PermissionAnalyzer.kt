// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import android.content.pm.PackageInfo

internal object PermissionAnalyzer {
    fun analyze(info: PackageInfo): List<RiskFinding> {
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

        val smsPermissions = setOf(
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS"
        )
        val behaviorFlags = buildList {
            if (permissions.any { it in smsPermissions }) add("SMS access")
            if ("android.permission.RECEIVE_BOOT_COMPLETED" in permissions) add("boot persistence")
            if ("android.permission.SYSTEM_ALERT_WINDOW" in permissions) add("screen overlay")
            if ("android.permission.REQUEST_INSTALL_PACKAGES" in permissions) add("package installation")
        }
        if (behaviorFlags.size >= 2) {
            findings += RiskFinding(
                "Combined high-impact capabilities",
                "The APK combines ${behaviorFlags.joinToString()}. This combination deserves review but does not establish malicious intent."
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
            info.activities.orEmpty().filter { it.exported && it.permission.isNullOrBlank() }
                .forEach { add("activity ${it.name}") }
            info.services.orEmpty().filter { it.exported && it.permission.isNullOrBlank() }
                .forEach { add("service ${it.name}") }
            info.receivers.orEmpty().filter { it.exported && it.permission.isNullOrBlank() }
                .forEach { add("receiver ${it.name}") }
            info.providers.orEmpty()
                .filter { it.exported && it.readPermission.isNullOrBlank() && it.writePermission.isNullOrBlank() }
                .forEach { add("provider ${it.name}") }
        }
        if (exportedComponents.isNotEmpty()) {
            findings += RiskFinding(
                "Externally accessible components",
                "Review whether other apps should be able to interact with: ${exportedComponents.joinToString()}"
            )
        }
        return findings
    }
}
