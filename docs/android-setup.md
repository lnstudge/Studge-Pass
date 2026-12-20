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
  `stable-x86_64-pc-windows-gnu` host builds.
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
