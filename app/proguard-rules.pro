# SniMesh VPN ProGuard / R8 Rules

# Keep gomobile Xray-core bindings (libv2ray.aar)
-keep class libv2ray.** { *; }
-keep class go.** { *; }
-keep interface libv2ray.** { *; }

# Keep hev-socks5-tunnel JNI bridge
-keep class hev.htproxy.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}

# BouncyCastle TLS certificate generation
-dontwarn org.bouncycastle.**
-keep class org.bouncycastle.jcajce.provider.** { *; }
-keep class org.bouncycastle.asn1.** { *; }
-keep class org.bouncycastle.cert.** { *; }
-keep class org.bouncycastle.operator.** { *; }

# Room & Moshi
-keep class * extends androidx.room.RoomDatabase
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod
-keep class io.github.i7m7r8.snimesh.data.local.** { *; }
-keep class io.github.i7m7r8.snimesh.domain.model.** { *; }

# Keep ZXing QR code core
-keep class com.google.zxing.** { *; }
