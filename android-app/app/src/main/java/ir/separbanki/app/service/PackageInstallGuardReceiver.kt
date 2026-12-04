package ir.separbanki.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.security.RulesRepository
import ir.separbanki.app.security.ThreatAnalyzer
import ir.separbanki.app.security.ThreatVerdict

/**
 * Layer 3b: Real Post-Install Permission Audit.
 * Listens for ACTION_PACKAGE_ADDED, inspects the newly installed package's requested permissions
 * using PackageManager, and alerts immediately with a one-tap ACTION_DELETE uninstall prompt
 * if dangerous bank-stealing permission combinations (READ_SMS + INTERNET, Accessibility + Overlay, etc.)
 * are found. Requires no SMS permissions.
 */
class PackageInstallGuardReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_PACKAGE_ADDED) return
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return

        val pkgName = intent.data?.schemeSpecificPart ?: return
        if (pkgName == context.packageName) return

        ThreatHistoryStore.init(context)
        RulesRepository.init(context)

        try {
            val pm = context.packageManager
            val pkgInfo = pm.getPackageInfo(pkgName, PackageManager.GET_PERMISSIONS)
            val appInfo = pkgInfo.applicationInfo
            val appLabel = appInfo?.let { pm.getApplicationLabel(it).toString() } ?: pkgName
            val requestedPerms = pkgInfo.requestedPermissions?.toList().orEmpty()

            val result = ThreatAnalyzer.analyzeApk(
                appName = appLabel,
                packageName = pkgName,
                permissions = requestedPerms
            )

            if (result.verdict == ThreatVerdict.DANGEROUS || result.riskScore >= 55) {
                val reasons = result.signals.take(2).joinToString(" · ") { it.label }
                ThreatHistoryStore.addRecord(
                    context = context,
                    source = "ممیزی پس از نصب",
                    title = "اپلیکیشن پرخطر نصب شد: $appLabel",
                    snippet = "$pkgName · $reasons",
                    verdict = result.verdict,
                    riskScore = result.riskScore
                )
                AlertNotifier.showPostInstallDangerWarning(
                    context = context,
                    appLabel = appLabel,
                    packageName = pkgName,
                    summary = "برنامه «$appLabel» مجوزهای پرخطر دارد ($reasons). پیشنهاد می‌شود فوراً حذف شود."
                )
            }
        } catch (_: Exception) {
            // Package info unavailable or uninstalled concurrently
        }
    }
}
