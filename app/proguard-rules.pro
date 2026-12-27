-keep class com.joshiestylesx.nvxsecure.MainActivity { *; }
-keep class com.joshiestylesx.nvxsecure.AttestationBridge { *; }
-keepclassmembers class com.joshiestylesx.nvxsecure.AttestationBridge {
    @android.webkit.JavascriptInterface <methods>;
}
