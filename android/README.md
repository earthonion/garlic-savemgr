# GarlicSaveMgr for Android

Native Kotlin and Jetpack Compose app for Android 10 and newer. The app connects
to a running Garlic SaveMgr instance on the PS5. Start SaveMgr separately and
put the phone and console on the same trusted network.

On launch, the app sends the same local PS5 discovery broadcast as GarlicTransfer.
Select a console from the results or enter its private IPv4 address. The app
contacts port 8082 only after selection. If SaveMgr is unavailable, the app
waits up to 45 seconds for it to respond. SaveMgr uses local HTTP.

[Download the Android 2.0.3 APK and PS5 ELF](https://github.com/earthonion/garlic-savemgr/releases/tag/v2.0.20)

## Features

- Choose a profile and filter saves by title, slot, platform and storage location.
  Tap a game to expand its save slots. Search results show matching slots automatically.
- Browse mounted files, add or replace files, and download encrypted images,
  decrypted ZIPs and individual files through Android's document picker.
- Export a whole game, use the console's configured cloud destination, or copy
  saves to USB.
- Use the console's Import, Encrypt, Decrypt and Resign actions. For a PS4
  image, select the matching companion file with the image.
- Link GarlicSaves for Save DB or private backups. Select a slot from a ZIP
  and confirm the destination before installation.
- Tap a Save DB card to read the full Markdown description. Screenshots are
  enabled by default.

The app checks ZIP imports for invalid paths and duplicate entries. The limit
for ZIP imports is 512 MB. Close mounted saves before switching profiles.
The app uses the backup settings already configured on the console.

## Build and test

Use JDK 17, Android SDK Platform 34 and Build Tools 34.0.0.

```sh
./gradlew :app:assembleDebug :app:testDebugUnitTest
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The unit tests cover discovery responses, address validation, console indexes,
API error handling and archive validation. Testing a live transfer requires
a running SaveMgr instance and an Android device.
