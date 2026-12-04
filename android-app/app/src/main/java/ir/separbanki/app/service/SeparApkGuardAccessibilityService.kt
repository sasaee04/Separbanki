package ir.separbanki.app.service

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.security.RulesRepository
import ir.separbanki.app.security.ThreatVerdict
import ir.separbanki.app.ui.ApkWarningActivity

/**
 * Layer 3a: Pre-Install APK Warning Guard.
 * Strictly scoped via accessibility_service_config.xml to Android's package installer screens.
 * On high-risk bait APK titles (using shared rules.v1.json apkBaitRegex), invokes GLOBAL_ACTION_BACK
 * to step back out of the installer screen and opens a full-screen Persian warning activity.
 *
 * Honest caveat: Android does not allow apps to silently block package installation, and OEM
 * installers (Samsung, Xiaomi/MIUI, Huawei) may vary in accessibility node visibility.
 * Layer 3b (PackageInstallGuardReceiver) therefore also audits permissions immediately after install.
 */
class SeparApkGuardAccessibilityService : AccessibilityService() {

    private var lastAlertTimestamp = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        ThreatHistoryStore.init(applicationContext)
        RulesRepository.init(applicationContext)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val root = rootInActiveWindow ?: return
        val screenText = collectNodeText(root)
        if (screenText.isBlank()) return

        val baitRegex = RulesRepository.activeRules.apkBaitRegex
        val now = System.currentTimeMillis()
        if (baitRegex.containsMatchIn(screenText) && now - lastAlertTimestamp > 8000L) {
            lastAlertTimestamp = now
            val snippet = screenText.take(120).trim()
            ThreatHistoryStore.addRecord(
                context = applicationContext,
                source = "نگهبان نصب APK",
                title = "هشدار نصب فایل APK مشکوک!",
                snippet = snippet,
                verdict = ThreatVerdict.DANGEROUS,
                riskScore = 92
            )

            // Step back from the package installer screen when supported by the OEM
            performGlobalAction(GLOBAL_ACTION_BACK)

            // Launch full-screen Persian warning explaining the risk honestly
            val warningIntent = Intent(applicationContext, ApkWarningActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra("detected_snippet", snippet)
            }
            runCatching { startActivity(warningIntent) }

            AlertNotifier.showThreatWarning(
                context = applicationContext,
                title = "توقف کنید! فایل APK مشکوک شناسایی شد",
                body = "فایل در حال نصب عنوان فریبنده (یارانه/ثنا/سهام عدالت) دارد. نصب آن می‌تواند منجر به سرقت رمز پویا شود.",
                notificationId = 3001
            )
        }
    }

    override fun onInterrupt() {
        // No background state to clear
    }

    private fun collectNodeText(node: AccessibilityNodeInfo?, depth: Int = 0): String {
        if (node == null || depth > 8) return ""
        val sb = StringBuilder()
        node.text?.let { if (it.isNotBlank()) sb.append(it).append(' ') }
        node.contentDescription?.let { if (it.isNotBlank()) sb.append(it).append(' ') }
        for (i in 0 until node.childCount) {
            sb.append(collectNodeText(node.getChild(i), depth + 1))
        }
        return sb.toString()
    }
}
