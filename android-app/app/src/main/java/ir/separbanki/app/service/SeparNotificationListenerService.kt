package ir.separbanki.app.service

import android.app.Notification
import android.content.Intent
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.content.ContextCompat
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.security.PiiRedactor
import ir.separbanki.app.security.RulesRepository
import ir.separbanki.app.security.ThreatAnalyzer
import ir.separbanki.app.security.ThreatVerdict

/**
 * Layer 1: On-Device Notification Listener for SMS apps and Iranian messengers.
 * - Runs 100% locally using ThreatAnalyzer + shared rules.v1.json; message text never leaves the device.
 * - Also powers the honest, limited OTP Shield heads-up ("هرگز این کد را در اختیار دیگران نگذارید")
 *   when a bank dynamic password notification arrives, with optional opt-in 30s VPN DNS pause.
 */
class SeparNotificationListenerService : NotificationListenerService() {

    private val monitoredPackages = mapOf(
        "com.google.android.apps.messaging" to "پیامک",
        "com.samsung.android.messaging" to "پیامک سامسونگ",
        "com.android.mms" to "پیامک",
        "ir.eitaa.messenger" to "ایتا",
        "app.rbmain.a" to "روبیکا",
        "ir.nasim" to "بله",
        "org.telegram.messenger" to "تلگرام",
        "com.whatsapp" to "واتساپ"
    )

    override fun onListenerConnected() {
        super.onListenerConnected()
        ThreatHistoryStore.init(applicationContext)
        RulesRepository.init(applicationContext)
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val sourceLabel = monitoredPackages[sbn.packageName] ?: return
        val extras = sbn.notification?.extras ?: return

        val sender = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val body = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
            ?: extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()

        if (body.isBlank()) return

        ThreatHistoryStore.init(applicationContext)
        RulesRepository.init(applicationContext)

        // Honest OTP Shield: heads-up warning when a genuine bank OTP arrives
        if (ThreatHistoryStore.otpShieldEnabled.value && ThreatAnalyzer.isBankOtpNotification(body)) {
            AlertNotifier.showOtpHeadsUpWarning(
                context = applicationContext,
                senderLabel = sender.ifBlank { sourceLabel }
            )
            // Optional, explicitly opt-in 30-second DNS pause if local VPN is already active
            if (ThreatHistoryStore.otp30sVpnPauseEnabled.value && SeparLocalVpnService.isRunning.value) {
                val pauseIntent = Intent(applicationContext, SeparLocalVpnService::class.java).apply {
                    action = SeparLocalVpnService.ACTION_OTP_PAUSE_30S
                }
                runCatching { ContextCompat.startForegroundService(applicationContext, pauseIntent) }
            }
        }

        val result = ThreatAnalyzer.analyzeSms(message = body, sender = sender)
        if (result.verdict == ThreatVerdict.DANGEROUS || result.riskScore >= 55) {
            val redacted = PiiRedactor.redact(body, sender)
            ThreatHistoryStore.addRecord(
                context = applicationContext,
                source = sourceLabel,
                title = result.headline,
                snippet = "${redacted.redactedSender}: ${redacted.redactedText.take(80)}",
                verdict = result.verdict,
                riskScore = result.riskScore
            )

            AlertNotifier.showThreatWarning(
                context = applicationContext,
                title = "هشدار سپر بانکی ($sourceLabel): ${result.headline}",
                body = "${result.summary} ${result.recommendedAction}",
                notificationId = (System.currentTimeMillis() % 100_000).toInt()
            )
        }
    }
}
