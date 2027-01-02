# Android build setup — native Windows (Phase 13)

This machine has no WSL, so Phase 13 builds Android natively on Windows
(D-1305 amended: the WSL split is deferred; host Rust builds keep the MinGW
`stable-x86_64-pc-windows-gnu` toolchain). Smart App Control is on: Google-
signed tools (Studio, SDK, emulator, adb) are fine, but self-built tools such
as `cargo-ndk.exe` may be blocked — approve them in Windows Security if a
"An application control policy has blocked this file" dialog appears.

## Keep C: small (this machine)

The C: system drive filled during Phase 13 setup (cargo `target\` alone
reached 87 GB). Everything bulky now lives on **D:** and must stay there:

- **Working copy:** `D:\dev\Studge-Pass` (never under `C:\Users\...`).
- **Persistent user env vars** — set these *before* installing anything:
  - `CARGO_TARGET_DIR=D:\DevCache\cargo-target` — all Rust build output.
  - `CARGO_HOME=D:\DevCache\cargo`, `RUSTUP_HOME=D:\DevCache\rustup` —
    toolchains, registry, cargo-ndk; user PATH points at
    `D:\DevCache\cargo\bin`.
  - `ANDROID_HOME` / `ANDROID_SDK_ROOT` = `D:\DevCache\Android\Sdk`,
    `ANDROID_NDK_HOME=D:\DevCache\Android\Sdk\ndk\27.1.12297006`,
    `ANDROID_AVD_HOME=D:\DevCache\android-avd` — SDK, NDK and emulator
    AVDs (AVD userdata grows over time; keep it off C:). New AVDs and SDK
    packages land on D: automatically with these set.
  - `GRADLE_USER_HOME=D:\DevCache\gradle`.
  - `PLAYWRIGHT_BROWSERS_PATH=D:\DevCache\ms-playwright`.
- **pnpm store:** `pnpm config set -g store-dir D:\DevCache\pnpm-store`
  (pnpm 12 keeps this in `%LOCALAPPDATA%\pnpm\config\config.yaml`; without
  it pnpm auto-places the store at the project drive's root, e.g.
  `D:\.pnpm-store`, because hardlinks cannot cross drives). npm cache:
  `npm config set cache D:\DevCache\npm-cache` (user `.npmrc`).
- **Stays on C: by choice:** the MinGW gnu host toolchain
  (`C:\Users\<user>\mingw64`, ~1 GB) — required for
  `stable-x86_64-pc-windows-gnu` host builds. Keep `C:\Users\<user>\mingw64\bin`
  on the user PATH: without it cold host builds fail (no assembler or
  linker — gcc/as/dlltool all live in that bin folder).
- **Known small remainders on C::** `%USERPROFILE%\.android` emulator
  config (~300 MB; only `avd\` moved, via `ANDROID_AVD_HOME`), pnpm's
  `config\config.yaml`, and app caches unrelated to this project.

Verify after any change: `sdkmanager --list_installed`,
`emulator -list-avds`, `cargo ndk --version`, `rustup show`, and a
`cargo build` — build output must appear under `D:\DevCache\cargo-target`
and C: free space must not move.

## 1. Android Studio + SDK + NDK + emulator

```powershell
winget install --id Google.AndroidStudio -e
```

First launch → **SDK Manager** → install:

- Android SDK Platform **latest stable — API 36 (Android 16) as of Dec 2026**;
  the SPEC sets `targetSdk` to "latest stable" and Google Play requires
  targetSdk 36+ for new apps — plus `platforms;android-34` (the
  credential-provider system API level) and `platforms;android-28` if you want
  to test the minSdk 28 floor
- Android SDK Build-Tools (latest, e.g. `36.0.0`)
- Android SDK Platform-Tools (`adb`)
- Android Emulator
- A system image for the emulator, e.g. `system-images;android-34;google_apis;x86_64`
- **NDK (Side by side)** — the pinned LTS: `ndk;27.1.12297006`
- CMake is **not** needed (the native code is Rust/cargo-ndk, not CMake)

Command-line alternative (no Studio UI):

```powershell
# Download "Command line tools only" from developer.android.com/studio,
# unzip to %ANDROID_HOME%\cmdline-tools\latest (D:\DevCache\Android\Sdk on this machine), then:
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$sdkmanager = "$env:ANDROID_HOME\cmdline-tools\latest\bin\sdkmanager.bat"
y | & $sdkmanager --sdk_root=$env:ANDROID_HOME --licenses
& $sdkmanager --sdk_root=$env:ANDROID_HOME "platform-tools" "platforms;android-36" "platforms;android-34" "build-tools;36.0.0" "emulator" "system-images;android-34;google_apis;x86_64" "ndk;27.1.12297006"
```

Add to PATH: `%ANDROID_HOME%\platform-tools`, `%ANDROID_HOME%\emulator`,
`%ANDROID_HOME%\cmdline-tools\latest\bin`.

Emulator AVD (Studio AVD Manager, or; `ANDROID_AVD_HOME` puts it on D:):

```powershell
& "$env:ANDROID_HOME\cmdline-tools\latest\bin\avdmanager.bat" create avd -n pixel_api34 -k "system-images;android-34;google_apis;x86_64" --device "pixel_6"
emulator -avd pixel_api34
```

If the emulator refuses to accelerate, enable *Windows Hypervisor Platform*
in Optional Features (or run `emulator -accel off`, slow).

## 2. Rust Android targets (host toolchain unchanged)

The three required ABIs (SPEC §12.6 / D-1305), on the toolchain the project
builds with:

```powershell
rustup target add --toolchain stable-x86_64-pc-windows-gnu `
  aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

`i686-linux-android` (x86) is optional — only needed for 32-bit x86 emulator
images; the pinned emulator image is x86_64, so it is not required.

ABI mapping: arm64-v8a → `aarch64-linux-android`, armeabi-v7a →
`armv7-linux-androideabi`, x86_64 → `x86_64-linux-android` (optional x86 →
`i686-linux-android`). Verify with
`rustup target list --installed --toolchain stable-x86_64-pc-windows-gnu`.

## 3. cargo-ndk

```powershell
# Use the gnu toolchain explicitly so no MSVC linker is needed:
cargo +stable-x86_64-pc-windows-gnu install cargo-ndk --locked
# Persistent user env (new terminals only — restart them after setting):
[Environment]::SetEnvironmentVariable('ANDROID_NDK_HOME', "$env:ANDROID_HOME\ndk\27.1.12297006", 'User')
```

`cargo ndk --version` verifies the install. Smart App Control may block the
self-built `cargo-ndk.exe` on first run — approve it in **Windows Security →
App & browser control → Smart App Control → History** if a "An application
control policy has blocked this file" dialog appears.

Build the core-ffi native libraries into the app's jniLibs (run from the
repo root, once `android/` exists):

```powershell
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 `
  -o ./android/app/src/main/jniLibs build -p studge-core-ffi --release
```

`cargo-ndk` maps the Rust targets to the ABI output directories
(`arm64-v8a/`, `armeabi-v7a/`, `x86_64/`) automatically.

## 4. Java / Gradle

Android Studio bundles a JDK; for command-line Gradle set `JAVA_HOME` to
Studio's JBR (`%LOCALAPPDATA%\Programs\Android Studio\jbr`) or install a
JDK 17+ (`winget install --id Microsoft.OpenJDK.17 -e`, which installs
machine-wide to `C:\Program Files\Microsoft\jdk-17.0.21.103-hotspot`).
The project uses the Gradle wrapper (`android/gradlew.bat`), so no separate
Gradle install is needed.

Set `JAVA_HOME` and prepend its `bin` to PATH as **persistent user env**
(avoid `setx PATH`, which truncates at 1024 chars):

```powershell
$jdk = 'C:\Program Files\Microsoft\jdk-17.0.21.103-hotspot'
[Environment]::SetEnvironmentVariable('JAVA_HOME', $jdk, 'User')
$p = [Environment]::GetEnvironmentVariable('Path', 'User')
[Environment]::SetEnvironmentVariable('Path', "$jdk\bin;$p", 'User')
```

The same `[Environment]::SetEnvironmentVariable(..., 'User')` pattern sets
`ANDROID_HOME` persistently; add `%ANDROID_HOME%\platform-tools`,
`%ANDROID_HOME%\emulator` and `%ANDROID_HOME%\cmdline-tools\latest\bin` to
the user PATH the same way. **Already-open terminals keep the old
environment — open a new terminal after setting these, then verify with
`java -version` (expect 17+) and `adb version`.**

## 5. Build and run (app shell, 13a M1)

From the repo root, with the env vars of "Keep C: small" set:

```powershell
# 1. Rust inputs: host cdylib, Kotlin UniFFI bindings, design tokens and the
#    3 ABI .so files (the script honors CARGO_TARGET_DIR; -SkipNative gives
#    Kotlin-only iteration)
.\scripts\android-build.ps1

# 2. Point Gradle at the SDK — android/local.properties (gitignored, one per
#    machine) must use FORWARD slashes; Java properties strip backslashes:
#      sdk.dir=D:/DevCache/Android/Sdk

# 3. Gradle, from android/
cd android
.\gradlew.bat --no-daemon assembleDebug               # debug APK
.\gradlew.bat --no-daemon testDebugUnitTest           # Kotlin unit tests
.\gradlew.bat --no-daemon connectedDebugAndroidTest   # emulator smoke test
```

Verify the platform install before the first build: `platforms;android-36`
must contain `android.jar` (~28 MB) and `source.properties`. An incomplete
platform (interrupted download) makes AGP fail with "Cannot query the value
of this provider" (empty boot classpath); reinstall it with
`sdkmanager --uninstall "platforms;android-36"` followed by the install
command from section 1.

Emulator smoke test from a fresh state (AVD booted, `adb devices` shows it):

```powershell
adb shell pm clear com.studge.pass
.\gradlew.bat --no-daemon connectedDebugAndroidTest
```

Docs screenshots (debug only, D-1309): build with `-PscreenshotMode=true`
(`assembleDebug assembleDebugAndroidTest`), install both APKs, then run
`ScreenshotDriverTest` in day and night mode and pull the PNGs:

```powershell
adb shell pm clear com.studge.pass
adb shell cmd uimode night no    # or: night yes  (file suffix follows uiMode)
adb shell am instrument -w -e class com.studge.pass.ScreenshotDriverTest `
  com.studge.pass.test/androidx.test.runner.AndroidJUnitRunner
adb pull /sdcard/Android/data/com.studge.pass/files/screenshots `
  ../docs/screenshots/phase-13a
```

Release builds hard-code `ALLOW_SCREENSHOTS=false` and cannot opt in.

CI runs the same steps on ubuntu-latest (`.github/workflows/ci.yml`, job
`android`): cargo-ndk 4.1.2, cmdline-tools pinned by URL + SHA-1, platform 36
/ build-tools 36.0.0 / NDK 27.1.12297006, then `android-build.ps1 -Toolchain
stable`, a generated-Kotlin freshness check (`git diff --exit-code` on the
committed bindings), and `assembleDebug` + `testDebugUnitTest`.

## 6. Try the autofill service on a device or emulator (Phase 13b follow-up A3)

Enable the service — Android 14 / API 34 path, verified on the studge-p3 AVD
(screenshots `docs/screenshots/phase-13b-followup/step-a3-01..02`):

1. Settings > Passwords & accounts.
2. Tap the autofill-service row (shows "None" by default) near the bottom of
   that screen.
3. Pick "Studge Pass autofill" in the service list.
4. OK on the "Use Studge Pass autofill?" consent dialog.

`adb shell settings get secure autofill_service` should then print
`com.studge.pass/com.studge.pass.autofill.StudgeAutofillService`.

Using it:

- Unlock the vault first, or tap a form field and choose the
  "Unlock Studge Pass to fill" row, which opens the unlock sheet.
- Open a login form in an allowlisted browser (docs/privileged-browsers.md),
  tap the username field, pick the dataset. Fill, save and per-origin iframe
  isolation were verified end-to-end on Firefox 162.0.2 (screenshots
  `step-a3-03..10`).
- The save flow works on new origins too (issue #156, fixed): with no
  matching vault item the service answers a SaveInfo-only response, so
  the system save dialog appears after the form is submitted — unlocked,
  and locked (the confirmation sheet unlocks first). Nothing is saved
  without the confirmation tap. Disable the browser's own manager while
  testing so the two prompts do not overlap — Firefox: Settings >
  Passwords > "Autofill in Firefox" off; Chrome: Settings > Password
  manager > offer to save passwords off.
- Chrome caveat (verified by logcat on this emulator): Chrome 113, the newest
  build installable without Play Store sign-in, never sends fill requests to
  the Android autofill framework — no `onFillRequest` reaches the service and
  the field stays in autofill state UNKNOWN. Framework integration (an
  "Autofill services" setting) arrived in much newer Chrome (135+); use
  Firefox for emulator testing here.

Local test pages without hosting: serve a folder on the host
(`python -m http.server 8000`) and run `adb reverse tcp:8000 tcp:8000`; the
emulator then reaches it at `http://localhost:8000/`. For a two-origin test,
embed an iframe from a different hostname that also resolves through the
reverse forward — e.g. parent on `http://localhost:8000/` with an iframe from
`http://127.0.0.1:8000/` (the matcher ignores ports but compares hosts
exactly). Fake credentials only.
