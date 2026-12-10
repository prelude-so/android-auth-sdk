# Optional features use compile-only libraries; apps that skip a feature do not ship its library.
-dontwarn androidx.browser.**
-dontwarn androidx.credentials.**
-dontwarn androidx.biometric.**
-dontwarn androidx.fragment.app.FragmentActivity

# The platform TLS module looks this method up by name.
-keepclassmembers class so.prelude.android.auth.http.NamedGroupsParameters {
    public java.lang.String[] getNamedGroups();
}
