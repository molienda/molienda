plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.molienda.s23shield"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.molienda.s23shield"
        minSdk = 29          // Android 10+ (Galaxy S23 Ultra ships with Android 13)
        targetSdk = 35
        versionCode = 3
        versionName = "1.0.2"
    }

    // Permanent signing key, supplied by CI from encrypted GitHub secrets.
    // Never commit the keystore or its password to the repository.
    val keystorePath = System.getenv("SIGNING_KEYSTORE")
    val keystorePassword = System.getenv("SIGNING_PASSWORD")
    val hasSigningKey = !keystorePath.isNullOrBlank() && !keystorePassword.isNullOrBlank() && file(keystorePath).exists()

    signingConfigs {
        if (hasSigningKey) {
            create("permanent") {
                storeFile = file(keystorePath!!)
                storePassword = keystorePassword
                keyAlias = "s23shield"
                keyPassword = keystorePassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasSigningKey) signingConfig = signingConfigs.getByName("permanent")
        }
    }
    lint {
        checkReleaseBuilds = false
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("com.google.android.material:material:1.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
}
