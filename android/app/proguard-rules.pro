# Minimal ProGuard / R8 rules for com.topjohnwu.samloader.
# androidx.webkit ships its own consumer ProGuard rules for WebView boundary interfaces.
-dontwarn org.chromium.support_lib_boundary.**
