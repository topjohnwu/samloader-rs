plugins {
  alias(libs.plugins.android.application)
}

android {
  namespace = "com.topjohnwu.samloader"
  compileSdk {
    version = release(37) {
      minorApiLevel = 1
    }
  }

  defaultConfig {
    applicationId = "com.topjohnwu.samloader"
    minSdk = 26
    targetSdk = 36
    versionCode = 1
    versionName = "1.0.0"

    buildConfigField("String", "APP_URL", "\"https://topjohnwu.github.io/samloader-rs/\"")
  }

  buildTypes {
    release {
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    }
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }

  buildFeatures {
    buildConfig = true
    aidl = false
    resValues = false
    shaders = false
  }

  packaging {
    resources {
      excludes += "/META-INF/{AL2.0,LGPL2.1}"
      excludes += "/META-INF/*.version"
      excludes += "/META-INF/*.kotlin_module"
      excludes += "kotlin/**"
      excludes += "DebugProbesKt.bin"
    }
  }
}

kotlin {
  jvmToolchain(17)
}

dependencies {
  implementation(libs.androidx.webkit)
}
