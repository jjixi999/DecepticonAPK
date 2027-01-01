// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@Composable
fun SafetyCheck(report: Report) {
    val uri = LocalUriHandler.current
    val sections = report.sections.toMap()
    val permissions = sections["Permissions"].orEmpty().map { it.second.removePrefix("android.permission.") }.toSet()
    val hash = sections["Signature and hashes"]?.firstOrNull { it.first == "File SHA-256" }?.second
    fun has(vararg names: String) = names.any { it in permissions }
    val flags = buildList {
        if (has("READ_SMS", "RECEIVE_SMS", "SEND_SMS")) add("Requests SMS access, which can expose one-time codes or send messages.")
        if (has("SYSTEM_ALERT_WINDOW")) add("Can ask to draw over other apps.")
        if (has("REQUEST_INSTALL_PACKAGES")) add("Can ask to install other apps.")
        if (has("INTERNET") && has("READ_CONTACTS", "READ_CALL_LOG")) add("Requests contacts or call history together with internet access.")
        if (has("INTERNET") && has("RECEIVE_BOOT_COMPLETED") && has("RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION"))
            add("Can start at boot and requests internet plus microphone, camera or location.")
    }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Safety check", color = Purple, fontWeight = FontWeight.Bold)
        if (flags.isEmpty()) Text("None of the checked permission patterns were found.")
        flags.forEach { Text("• $it") }
        Text("This checks permissions only. It is not a malware scan and cannot show that an APK is safe.")
        if (hash != null) Button(onClick = { uri.openUri("https://www.virustotal.com/gui/file/$hash") }) { Text("CHECK ON VIRUSTOTAL") }
    }
}
