package io.ofvpn.android.core

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class InstalledAppInfo(
    val packageName: String,
    val appLabel: String,
)

/**
 * Discovers real launchable / user-installed Android apps via PackageManager
 * for per-app split tunneling and `failClosed` rules.
 */
object InstalledAppScanner {
    suspend fun scanApps(context: Context): List<InstalledAppInfo> = withContext(Dispatchers.IO) {
        runCatching {
            val pm = context.packageManager
            val selfPkg = context.packageName
            val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val activities = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(launcherIntent, 0)
            }
            val seen = LinkedHashMap<String, InstalledAppInfo>()
            activities.forEach { resolveInfo ->
                val pkg = resolveInfo.activityInfo?.packageName ?: return@forEach
                if (pkg == selfPkg || seen.containsKey(pkg)) return@forEach
                val label = resolveInfo.loadLabel(pm)?.toString()?.trim().orEmpty().ifEmpty { pkg }
                seen[pkg] = InstalledAppInfo(packageName = pkg, appLabel = label)
            }
            seen.values.sortedBy { it.appLabel.lowercase() }
        }.getOrDefault(emptyList())
    }
}
