plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val signingStore = providers.environmentVariable("RIFTWELD_SIGNING_STORE").orNull
val signingStorePassword = providers.environmentVariable("RIFTWELD_SIGNING_STORE_PASSWORD").orNull
val signingKeyAlias = providers.environmentVariable("RIFTWELD_SIGNING_KEY_ALIAS").orNull
val signingKeyPassword = providers.environmentVariable("RIFTWELD_SIGNING_KEY_PASSWORD").orNull

android {
    namespace = "com.riftweld.authenticator"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.riftweld.authenticator"
        minSdk = 31
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables.useSupportLibrary = true
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    if (!signingStore.isNullOrBlank() && !signingStorePassword.isNullOrBlank() &&
        !signingKeyAlias.isNullOrBlank() && !signingKeyPassword.isNullOrBlank()) {
        signingConfigs {
            create("privateDistribution") {
                storeFile = file(signingStore)
                storePassword = signingStorePassword
                keyAlias = signingKeyAlias
                keyPassword = signingKeyPassword
            }
        }
        buildTypes.getByName("release").signingConfig = signingConfigs.getByName("privateDistribution")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.10.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlin:kotlin-test:2.0.21")
}
