plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "com.example.apksotool"
    compileSdk = 34
    defaultConfig {
        applicationId = "com.example.apksotool"
        minSdk = 26
        targetSdk = 33
        versionCode = 1
        versionName = "1.0"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    packaging {
        jniLibs { useLegacyPackaging = true }
        resources {
            excludes += setOf("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA",
                "META-INF/LICENSE*", "META-INF/NOTICE*", "META-INF/DEPENDENCIES",
                "META-INF/versions/**", "META-INF/INDEX.LIST", "META-INF/MANIFEST.MF")
        }
    }
}
dependencies {
    implementation("org.apktool:apktool-lib:2.9.3")
    implementation("com.android.tools.build:apksig:8.2.0")
    implementation("org.bouncycastle:bcpkix-jdk15to18:1.77")
    implementation("com.github.zhkl0228:capstone:3.1.4")
}
