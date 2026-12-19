# Android build setup — native Windows (Phase 13)

This machine has no WSL, so Phase 13 builds Android natively on Windows
(D-1305 amended: the WSL split is deferred; host Rust builds keep the MinGW
`stable-x86_64-pc-windows-gnu` toolchain). Smart App Control is on: Google-
signed tools (Studio, SDK, emulator, adb) are fine, but self-built tools such
as `cargo-ndk.exe` may be blocked — approve them in Windows Security if a
"An application control policy has blocked this file" dialog appears.

## 1. Android Studio + SDK + NDK + emulator

```powershell
winget install --id Google.AndroidStudio -e
```

First launch → **SDK Manager** → install:

- Android SDK Platform (latest stable, e.g. API 35) and `platforms;android-34`
  (the credential-provider system API level)
- Android SDK Build-Tools (latest)
- Android SDK Platform-Tools (`adb`)
- Android Emulator
- A system image for the emulator, e.g. `system-images;android-34;google_apis;x86_64`
- **NDK (Side by side)** — latest LTS, e.g. `ndk;27.1.12297006`

Command-line alternative (no Studio UI):

```powershell
# Download "Command line tools only" from developer.android.com/studio,
# unzip to %LOCALAPPDATA%\Android\Sdk\cmdline-tools\latest, then:
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$sdkmanager = "$env:ANDROID_HOME\cmdline-tools\latest\bin\sdkmanager.bat"
y | & $sdkmanager --sdk_root=$env:ANDROID_HOME --licenses
& $sdkmanager --sdk_root=$env:ANDROID_HOME "platform-tools" "platforms;android-35" "platforms;android-34" "build-tools;35.0.0" "emulator" "system-images;android-34;google_apis;x86_64" "ndk;27.1.12297006"
```

Add to PATH: `%ANDROID_HOME%\platform-tools`, `%ANDROID_HOME%\emulator`,
`%ANDROID_HOME%\cmdline-tools\latest\bin`.

Emulator AVD (Studio AVD Manager, or):

```powershell
& "$env:ANDROID_HOME\cmdline-tools\latest\bin\avdmanager.bat" create avd -n pixel_api34 -k "system-images;android-34;google_apis;x86_64" --device "pixel_6"
emulator -avd pixel_api34
```

If the emulator refuses to accelerate, enable *Windows Hypervisor Platform*
in Optional Features (or run `emulator -accel off`, slow).

## 2. Rust Android targets (host toolchain unchanged)

```powershell
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

ABI mapping: arm64-v8a → `aarch64-linux-android`, armeabi-v7a →
`armv7-linux-androideabi`, x86_64 → `x86_64-linux-android`.

## 3. cargo-ndk

```powershell
cargo install cargo-ndk --locked
$env:ANDROID_NDK_HOME = "$env:ANDROID_HOME\ndk\27.1.12297006"
```

Build the core-ffi native libraries into the app's jniLibs (run from the
repo root, once `android/` exists):

```powershell
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 `
  -o ./android/app/src/main/jniLibs build -p studge-core-ffi --release
```

`cargo-ndk` maps the Rust targets to the ABI output directories
(`arm64-v8a/`, `armeabi-v7a/`, `x86_64/`) automatically.

## 4. Java / Gradle

Android Studio bundles a JDK; for command-line Gradle set
`JAVA_HOME` to Studio's JBR (`%LOCALAPPDATA%\Programs\Android Studio\jbr`)
or install a JDK 17+ (`winget install --id Microsoft.OpenJDK.17 -e`).
The project uses the Gradle wrapper (`android/gradlew.bat`), so no separate
Gradle install is needed.
