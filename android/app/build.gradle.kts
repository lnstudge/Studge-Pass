plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.compose.compiler)
}

val screenshotMode = providers.gradleProperty("screenshotMode").orNull == "true"

// R-1303 hard guard: screenshot mode is debug-only. The release build type
// below hard-codes ALLOW_SCREENSHOTS=false, and this configuration-time
// check makes pairing -PscreenshotMode=true with any task that can build a
// release variant a loud failure instead of a silently capture-able release
// artifact. Uses startParameter (configuration-cache safe), not whenReady.
val requestedTasks = gradle.startParameter.taskNames.map { it.lowercase() }
val mayBuildRelease = requestedTasks.isEmpty() ||
    requestedTasks.any { it.contains("release") || it == "build" || it == "assemble" || it == "check" }
if (screenshotMode && mayBuildRelease) {
  throw GradleException(
    "screenshotMode=true is debug-only (R-1303): release builds hard-code ALLOW_SCREENSHOTS=false"
  )
}

android {
  namespace = "com.studge.pass"
  // 36 = latest stable platform in the SDK repository (SPEC §12.6 "latest
  // stable"); the scaffold template's 37 is not published in the stable repo.
  compileSdk = 36
  defaultConfig {
    applicationId = "com.studge.pass"
    minSdk = 28
    targetSdk = 36
    versionCode = 1
    versionName = "0.1.0"
    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
  }

  buildTypes {
    debug {
      // Local screenshot capture only: FLAG_SECURE blocks adb screencap by
      // design (R-1303), so docs screenshots are taken from a debug build
      // started with -PscreenshotMode=true. Release is hard-coded false and
      // cannot opt in.
      buildConfigField("boolean", "ALLOW_SCREENSHOTS", screenshotMode.toString())
    }
    release {
      isMinifyEnabled = false
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
    }
  }
  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }
  buildFeatures {
    compose = true
    aidl = false
    buildConfig = true
    shaders = false
  }

  packaging {
    resources {
      excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
    jniLibs {
      // The .so files are produced by scripts/android-build.ps1 (cargo-ndk,
      // 3 ABIs per SPEC §12.6 / D-1305) into src/main/jniLibs; keep debug
      // symbols out of the APK.
      useLegacyPackaging = false
    }
  }
}

kotlin {
  jvmToolchain(17)
}

dependencies {
  val composeBom = platform(libs.androidx.compose.bom)
  implementation(composeBom)
  androidTestImplementation(composeBom)

  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.process)
  implementation(libs.androidx.activity.compose)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.viewmodel.compose)

  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.compose.material3)
  debugImplementation(libs.androidx.compose.ui.tooling)

  // BiometricPrompt guards unlock (SPEC §12.1, R-1307).
  implementation(libs.androidx.biometric)

  // Inline autofill suggestions on API 30+ keyboards (13b, SPEC §12.3).
  implementation(libs.androidx.autofill)

  // JNA is the runtime the generated UniFFI Kotlin bindings load the native
  // library through; Android requires the @aar artifact.
  implementation("net.java.dev.jna:jna:${libs.versions.jna.get()}@aar")

  // Local unit tests
  testImplementation(libs.junit)
  testImplementation(libs.kotlinx.coroutines.test)

  // Instrumented tests (emulator smoke test)
  androidTestImplementation(libs.androidx.compose.ui.test.junit4)
  debugImplementation(libs.androidx.compose.ui.test.manifest)
  androidTestImplementation(libs.androidx.test.core)
  androidTestImplementation(libs.androidx.test.ext.junit)
  androidTestImplementation(libs.androidx.test.runner)
  androidTestImplementation(libs.androidx.test.espresso.core)
  androidTestImplementation(libs.androidx.test.uiautomator)
}
