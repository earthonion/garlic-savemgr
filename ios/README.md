# GarlicSaveMgr for iPhone · 0.1.0-alpha.2

This is an **untested alpha** for iOS 16 or newer. Keep a separate backup of your saves.
The unsigned IPA is intended for personal signing with AltStore Classic. Install it
through AltStore on your iPhone with AltServer running on a Mac or Windows PC.
Free Apple Accounts require a refresh every seven days.

1. Start Garlic SaveMgr v2.0.12 on the PS5. Connect both devices to the same trusted network.
2. Enter the PS5's private IPv4 address and allow Local Network access. The app uses HTTP on port 8082.
3. Select a profile and expand a save. Choose **Download encrypted copy**, then **Save to Files**.
   For a console backup, configure the destination on the PS5 first.
4. Use **Save DB** or **My backups** to link GarlicSaves and download files.

The alpha has no automatic discovery, payload delivery, console imports, save editing or
decrypted exports. Avoid changing the console library during a transfer. The app checks the
selected index before starting a transfer, but the console can still rescan its library.

Build on macOS with Xcode and the iPhoneOS SDK using `bash ios/build.sh` from the repository root.
The script produces an unsigned arm64 IPA in `ios/`. The repository's GPL-3.0 license applies.
