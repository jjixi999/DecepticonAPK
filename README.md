# Decepticon APK Analysis
Native Kotlin and Jetpack Compose app that analyzes selected APKs locally. It never installs or executes the selected file.

The local static scan hashes the APK, reads package/manifest metadata, permissions, components and signing-certificate details, inventories embedded code/native files, and checks bounded DEX/resource contents for selected APIs, strings, URLs and possible embedded secrets. This uses string/metadata heuristics, not complete decompilation or semantic analysis. ZIP entries are never extracted; scanning is limited to 256 MiB input, 4,096 archive entries, 256 candidate files, 4 MiB per file and 32 MiB total scanned content.

For known-file reputation, the user can optionally enter their own VirusTotal API key and explicitly consent to a SHA-256 lookup. Only the hash is sent; the APK, filename, and contents are not uploaded. The key is used for that request and is not saved. A VirusTotal no-record response is inconclusive, and vendor counts can have false positives. A multi-engine consensus is required for MALICIOUS classification.

No offline malware signature corpus or YARA runtime is bundled, and the app does not currently classify known malware families such as trojans, spyware, ransomware, adware, or PUA from signatures. Without VirusTotal, results are heuristic and may be INCONCLUSIVE. SAFE means only that the checked VirusTotal report had no malicious/suspicious votes from at least 10 engines; it is not a guarantee of safety.

The linked [apkAnalyzer](https://github.com/worldtreeboy/apkAnalyzer) is a separate Python desktop tool. Hypatia was reviewed but not incorporated: its repository is archived and AGPL-3.0 licensed. No Hypatia source or signature database is bundled.

The results screen can request deletion of the selected original APK after a separate confirmation. Deletion depends on the selected file provider's permissions and support; the app does not modify or sanitize APKs. A temporary copy used for analysis is removed automatically.

## Build
1. Open this folder in Android Studio (Ladybug or newer) with JDK 17 or later and Android SDK 35.
2. Sync Gradle. The first sync downloads Gradle 8.9 and the dependencies.
3. Run on a device (Android 8.0+), or Build > Build APK(s). Output: app/build/outputs/apk/debug/

No wrapper scripts or JAR are included. For command-line builds, run `gradle wrapper` once.

## Status
Builds with GitHub Actions. Not yet tested on a device. Download the APK from Releases.

## Validation status
The GitHub Actions build compiles and packages the debug APK. No controlled malware samples or VirusTotal API key are available in this repository session, so positive/negative threat-intelligence behavior and on-device UI behavior still need device testing. EICAR is supported as a harmless signature test string; it is not an Android malware sample.

Recommended device checks: a clean APK, an APK with EICAR text added as an asset, malformed and oversized archives, a high-entry-count archive, VirusTotal hash lookup with an authorized key (including unknown hash/rate-limit cases), cancellation, and small-screen layout.

## Limits
- The robot is one flat image (from your reference). Head and shoulder motion is a gentle mesh warp, not articulation.
- The title uses the system font.
- Package parsing depends on the device's Android version. Split APK bundles are not supported.
- VirusTotal access requires the user's own API key and internet access; free API rate/usage limits apply.
- YARA scanning, full DEX decompilation, runtime behavior analysis, and malicious URL/domain feed checks are not implemented.

## Credits
Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.  
Created with Claude. Design by ChatGPT.
