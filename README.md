# Decepticon APK Analysis
Native Kotlin and Jetpack Compose app that reads APK metadata locally. It never installs or runs the selected file.

The risk report uses metadata heuristics to highlight selected powerful permissions, accessibility services, startup behavior, and externally accessible components. It also scans bounded portions of DEX and readable archive files for selected code-capability references and possible embedded secrets; matched secret values are not displayed. This is basic string matching, not full decompilation or semantic analysis. These indicators do not prove an APK is malicious, and the absence of indicators does not prove it is safe. This is not an antivirus scanner and does not analyze runtime behavior or network activity. File and certificate SHA-256 hashes are shown for comparison with trusted threat-intelligence sources.

The linked [apkAnalyzer](https://github.com/worldtreeboy/apkAnalyzer) is a separate Python desktop tool. This Android app does not bundle or run that project; it implements a small, bounded on-device subset of static string checks.

The results screen can request deletion of the selected original APK after a separate confirmation. Deletion depends on the selected file provider's permissions and support; the app does not modify or sanitize APKs. A temporary copy used for analysis is removed automatically.

## Build
1. Open this folder in Android Studio (Ladybug or newer) with JDK 17 or later and Android SDK 35.
2. Sync Gradle. The first sync downloads Gradle 8.9 and the dependencies.
3. Run on a device (Android 8.0+), or Build > Build APK(s). Output: app/build/outputs/apk/debug/

No wrapper scripts or JAR are included. For command-line builds, run `gradle wrapper` once.

## Status
Builds with GitHub Actions. Not yet tested on a device. Download the APK from Releases.

## Test checklist
Upload button and picker; a known APK; a renamed non-APK file; a large APK; backgrounding; "Remove animations" setting; a small screen.

## Limits
- The robot is one flat image (from your reference). Head and shoulder motion is a gentle mesh warp, not articulation.
- The title uses the system font.
- Package parsing depends on the device's Android version. Split APK bundles are not supported.
- Certificate hash needs Android 9+ and may show Unavailable.
- Compile SDK and API references inside code are not analyzed.

## Credits
Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.  
Created with Claude. Design by ChatGPT.
