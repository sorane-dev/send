plugins {
    id("com.android.application")
    kotlin("android")
    kotlin("plugin.compose")
}

android {
    namespace = "dev.sorane.send.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.sorane.send"
        minSdk = 26
        targetSdk = 36
        versionCode = providers.gradleProperty("sendVersionCode").orNull?.toInt() ?: 1
        versionName = providers.gradleProperty("sendVersionName").orNull ?: "0.1.0-beta.1"
        ndk { abiFilters += setOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }

    val uploadKey = providers.environmentVariable("SEND_ANDROID_UPLOAD_KEYSTORE").orNull
    if (uploadKey != null) {
        val passwordFile = providers.environmentVariable("SEND_ANDROID_UPLOAD_PASSWORD_FILE").get()
        signingConfigs.create("playUpload") {
            storeFile = file(uploadKey)
            storeType = "PKCS12"
            storePassword = providers.fileContents(layout.projectDirectory.file(passwordFile)).asText.get().trim()
            keyAlias = "soranesend-upload"
            keyPassword = storePassword
        }
        buildTypes.named("release") {
            signingConfig = signingConfigs.getByName("playUpload")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    buildTypes.named("debug") {
        buildConfigField("String", "RELAY_URL", "\"http://10.0.2.2:8080/api/delivery/v1\"")
        manifestPlaceholders["cleartextTraffic"] = "true"
    }
    buildTypes.named("release") {
        buildConfigField("String", "RELAY_URL", "\"https://send.sorane.dev/api/delivery/v1\"")
        manifestPlaceholders["cleartextTraffic"] = "false"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(project(":send-android"))

    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
}
