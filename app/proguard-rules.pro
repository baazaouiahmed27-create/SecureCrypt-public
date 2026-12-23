# SecureCrypt: نستدعي واجهة BouncyCastle المباشرة (SCrypt وX25519) دون انعكاس.
-keep class org.bouncycastle.crypto.generators.SCrypt { *; }
-keep class org.bouncycastle.crypto.generators.Argon2BytesGenerator { *; }
-keep class org.bouncycastle.crypto.params.Argon2Parameters** { *; }
-keep class org.bouncycastle.crypto.params.X25519** { *; }
-dontwarn org.bouncycastle.**
-dontwarn javax.naming.**
