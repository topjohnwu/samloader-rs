import java.io.StringReader
import java.util.Properties

plugins {
  alias(libs.plugins.android.application)
}

val signingProperties = Properties().apply {
  providers.fileContents(rootProject.layout.projectDirectory.file("signing.properties"))
    .asText
    .orNull
    ?.let { load(StringReader(it)) }
}

fun signingValue(key: String): String? =
  signingProperties.getProperty(key)?.takeIf { it.isNotBlank() }

val keystorePath = signingValue("storeFile")
val keystorePassword = signingValue("storePassword")
val keystoreAlias = signingValue("keyAlias")
val keystoreKeyPassword = signingValue("keyPassword")

val signingValues = listOf(keystorePath, keystorePassword, keystoreAlias, keystoreKeyPassword)
val hasSigningConfig = signingValues.all { it != null }
if (!hasSigningConfig && signingValues.any { it != null }) {
  error(
    "Incomplete signing configuration in signing.properties: " +
      "storeFile, storePassword, keyAlias, and keyPassword must all be set.",
  )
}

val customKeystoreFile = keystorePath?.let { rootProject.file(it) }

android {
  namespace = "com.topjohnwu.samloader"
  compileSdk {
    version = release(37) {
      minorApiLevel = 2
    }
  }

  defaultConfig {
    applicationId = "com.topjohnwu.samloader"
    minSdk = 26
    targetSdk = 37
    versionCode = 1
    versionName = "1.0.0"

    buildConfigField("String", "APP_URL", "\"https://topjohnwu.github.io/samloader-rs/\"")
  }

  if (hasSigningConfig) {
    signingConfigs {
      create("custom") {
        storeFile = customKeystoreFile
        storePassword = keystorePassword
        keyAlias = keystoreAlias
        keyPassword = keystoreKeyPassword
      }
    }
  }

  buildTypes {
    val activeSigningConfig = signingConfigs.findByName("custom")
      ?: signingConfigs.getByName("debug")
    debug {
      signingConfig = activeSigningConfig
    }
    release {
      signingConfig = activeSigningConfig
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    }
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
  }

  buildFeatures {
    buildConfig = true
    aidl = false
    resValues = false
    shaders = false
  }

  dependenciesInfo {
    includeInApk = false
    includeInBundle = false
  }

  packaging {
    resources {
      excludes += "/META-INF/{AL2.0,LGPL2.1}"
      excludes += "/META-INF/*.version"
      excludes += "/META-INF/*.kotlin_module"
      excludes += "/META-INF/com/android/build/gradle/app-metadata.properties"
      excludes += "/META-INF/version-control-info.textproto"
      excludes += "kotlin/**"
      excludes += "DebugProbesKt.bin"
    }
  }
}

kotlin {
  compilerOptions {
    freeCompilerArgs.addAll(
      "-Xno-param-assertions",
      "-Xno-call-assertions",
      "-Xno-receiver-assertions",
    )
  }
}
