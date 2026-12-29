# Decepticon APK Analysis
Native Kotlin and Jetpack Compose app that reads APK metadata locally. It never installs or runs the selected file.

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
