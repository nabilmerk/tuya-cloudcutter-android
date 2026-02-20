# Add project specific ProGuard rules here.
-keepattributes *Annotation*
-keepattributes SourceFile,LineNumberTable
-keep public class * extends android.app.Service

# Keep exploit classes
-keep class com.tuya.lightleak.exploit.** { *; }
-keep class com.tuya.lightleak.network.** { *; }
