import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// توقيع النشر: يقرأ keystore.properties (محلي، خارج Git) إن وُجد، وإلا يستعمل
// مفتاح debug مع تحذير — يصلح للتجربة فقط ولا يصلح لرفعه على Play Store.
// لإنشاء مفتاح توقيع حقيقي:
//   keytool -genkeypair -v -keystore release.keystore -alias securecrypt \
//     -keyalg RSA -keysize 2048 -validity 10000
// ثم أنشئ app/keystore.properties (لا تضفه لِـ Git) بالشكل:
//   storeFile=/المسار/الكامل/release.keystore
//   storePassword=...
//   keyAlias=securecrypt
//   keyPassword=...
val keystorePropsFile = rootProject.file("app/keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) keystorePropsFile.inputStream().use { load(it) }
}
val hasReleaseSigning = keystorePropsFile.exists() &&
    keystoreProps.getProperty("storeFile") != null

android {
    namespace = "com.securecrypt.app"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.securecrypt.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 10
        versionName = "3.0.0-core.8"
    }
    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // لا نستخدم مفتاح debug لتوقيع release.
            if (hasReleaseSigning) signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
    packaging {
        resources { excludes += setOf("/META-INF/{AL2.0,LGPL2.1}", "/META-INF/versions/**", "META-INF/DEPENDENCIES") }
    }
    bundle {
        // AAB: فصل الموارد حسب اللغة فعلاً (كل جهاز يحمّل لغته فقط)، ودعم تنزيل فوري غير مُستخدَم هنا.
        language { enableSplit = true }
        density { enableSplit = true }
        abi { enableSplit = true }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.09.03"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.biometric:biometric:1.1.0") // قفل التطبيق بالبصمة أو قفل الجهاز
    implementation("androidx.fragment:fragment-ktx:1.8.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1") // scrypt + X25519
    implementation(project(":core"))                          // SCF5 engine (pure Kotlin/JVM)
    testImplementation("junit:junit:4.13.2")
}

// افشل فقط عند طلب إخراج release، ولا تمنع مهام debug والاختبارات من العمل.
tasks.configureEach {
    if (name.startsWith("assemble", ignoreCase = true) ||
        name.startsWith("bundle", ignoreCase = true) ||
        name.startsWith("package", ignoreCase = true)) {
        if (name.contains("Release", ignoreCase = true)) {
            doFirst {
                if (!hasReleaseSigning) throw GradleException(
                    "Release signing is not configured. Create app/keystore.properties with a private release keystore; " +
                        "debug signing must never be used for a distributable release."
                )
            }
        }
    }
}
