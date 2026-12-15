// Build the core first: apps/build-core.sh android
plugins {
    id("com.android.application")
}

android {
    namespace = "org.aegismanet.leaf"
    compileSdk = 36

    defaultConfig {
        applicationId = "org.aegismanet.leaf"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // UniFFI's Kotlin bindings call the core through JNA (dual Apache-2.0 / LGPL-2.1;
    // used under Apache-2.0).
    implementation("net.java.dev.jna:jna:5.18.1@aar")
}
