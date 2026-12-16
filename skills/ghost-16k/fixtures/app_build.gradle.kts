plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.ghostdemo"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.example.ghostdemo"
        minSdk = 24
        targetSdk = 35
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.acme.video.kit)
    implementation("com.vendor.analytics:pulse-sdk:4.1.0")
}
