plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.compose)
  alias(libs.plugins.google.devtools.ksp)
}

// Native cores are fetched pinned + SHA-256 verified by tools/fetch-cores.sh
// (CI runs it with cache). A release build without them would ship a VPN that
// cannot tunnel, so fail loudly instead of producing a dummy APK.
val requiredCores = listOf("libv2ray.aar", "hev-socks5-tunnel.aar")
gradle.taskGraph.whenReady {
  val wantsRelease = allTasks.any { it.name.contains("Release") }
  if (wantsRelease) {
    val missing = requiredCores.filter { !file("libs/$it").exists() }
    check(missing.isEmpty()) {
      "Missing native core(s) $missing in app/libs/. Run tools/fetch-cores.sh first."
    }
  }
}

android {
  namespace = "io.github.i7m7r8.snimesh"
  compileSdk { version = release(37) { minorApiLevel = 2 } }

  defaultConfig {
    applicationId = "io.github.i7m7r8.snimesh"
    // hev-socks5-tunnel.aar declares minSdk 29; manifest merger rejects 26
    // (CI run #10). Overriding would install on API 26-28 with a tunnel core
    // that may not run there, so the floor is honest: Android 10+.
    minSdk = 29
    targetSdk = 35
    versionCode = 1
    versionName = "1.0.0"
  }

  // Committed release keystore (base64 in keystore/ for text-only transport,
  // decoded by CI / tools/fetch-cores.sh). The key is public by design so
  // every build is installable/updatable; rotate before any store release.
  signingConfigs {
    create("release") {
      storeFile = file("${rootDir}/keystore/snimesh-release.jks")
      storeType = "PKCS12"
      storePassword = "snimesh"
      keyAlias = "snimesh"
      keyPassword = "snimesh"
    }
  }

  splits {
    abi {
      isEnable = true
      reset()
      include("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
      isUniversalApk = true
    }
  }

  buildTypes {
    release {
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      signingConfig = signingConfigs.getByName("release")
    }
  }
  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }
  buildFeatures {
    compose = true
    buildConfig = true
  }
  packaging {
    resources {
      excludes += setOf(
        "META-INF/DEPENDENCIES",
        "META-INF/LICENSE",
        "META-INF/LICENSE.md",
        "META-INF/LICENSE.txt",
        "META-INF/NOTICE",
        "META-INF/NOTICE.md",
        "META-INF/NOTICE.txt",
        "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
        "META-INF/*.SF",
        "META-INF/*.DSA",
        "META-INF/*.RSA",
      )
    }
    jniLibs {
      useLegacyPackaging = true
    }
  }
}

dependencies {
  // AndroidLibXrayLite (libv2ray.aar) + hev-socks5-tunnel.aar, fetched pinned
  // and checksum-verified into app/libs/ by tools/fetch-cores.sh.
  implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar", "*.jar"))))

  implementation(platform(libs.androidx.compose.bom))
  implementation(libs.androidx.activity.compose)
  implementation(libs.androidx.camera.camera2)
  implementation(libs.androidx.camera.core)
  implementation(libs.androidx.camera.lifecycle)
  implementation(libs.androidx.camera.view)
  implementation(libs.androidx.compose.material.icons.core)
  implementation(libs.androidx.compose.material.icons.extended)
  implementation(libs.androidx.compose.material3)
  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.graphics)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.datastore.preferences)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.viewmodel.compose)
  implementation(libs.androidx.navigation.compose)
  implementation(libs.androidx.room.ktx)
  implementation(libs.androidx.room.runtime)
  implementation(libs.kotlinx.coroutines.android)
  implementation(libs.kotlinx.coroutines.core)
  implementation(libs.moshi.kotlin)
  implementation(libs.bouncycastle.bcprov)
  implementation(libs.bouncycastle.bcpkix)
  implementation(libs.zxing.core)
  debugImplementation(libs.androidx.compose.ui.tooling)
  "ksp"(libs.androidx.room.compiler)
  "ksp"(libs.moshi.kotlin.codegen)
}
