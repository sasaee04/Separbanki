package ir.separbanki.app.service

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.security.ThreatVerdict

/**
 * Layer 3: Pre-Install APK Warning Guard.
 * Strictly scoped via accessibility_service_config.xml to Android's package installer screens.
 * Alerts the user immediately if a suspicious bait APK (Yaraneh, Sana, Kalabarg, etc.) is being installed.
 */
class SeparApkGuardAccessibilityService : AccessibilityService() {

    private val baitTitleRegex = Regex("""(یارانه|ثنا|ابلاغیه|سهام\s*عدالت|کالابرگ|عدالت|مرسوله\s*پستی)""")
    private var lastAlertTimestamp = 0L

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val root = rootInActiveWindow ?: return
        val screenText = collectNodeText(root)
        if (screenText.isBlank()) return

        val now = System.currentTimeMillis()
        if (baitTitleRegex.containsMatchIn(screenText) && now - lastAlertTimestamp > 8000L) {
            lastAlertTimestamp = now
            val snippet = screenText.take(100)
            ThreatHistoryStore.addRecord(
                context = applicationContext,
                source = "نگهبان نصب APK",
                title = "هشدار نصب فایل APK مشکوک!",
                snippet = snippet,
                verdict = ThreatVerdict.DANGEROUS,
                riskScore = 92
            )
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
        for (i in 0 until node.childCount) {
            sb.append(collectNodeText(node.getChild(i), depth + 1))
        }
        return sb.toString()
    }
}
