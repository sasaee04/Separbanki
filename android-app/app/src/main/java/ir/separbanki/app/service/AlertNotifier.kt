package ir.separbanki.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.app.NotificationCompat
import ir.separbanki.app.MainActivity
import ir.separbanki.app.ui.OtpGuidanceActivity

object AlertNotifier {
    const val CHANNEL_ALERTS = "separ_phishing_alerts"
    const val CHANNEL_VPN_STATUS = "separ_vpn_foreground"
    const val CHANNEL_OTP_SHIELD = "separ_otp_heads_up"

    private const val GROUP_DNS_BLOCKS = "ir.separbanki.GROUP_DNS_BLOCKS"
    private const val SUMMARY_DNS_NOTIFICATION_ID = 2500

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val alertsChannel = NotificationChannel(
            CHANNEL_ALERTS,
            "هشدارهای فوری ضد فیشینگ سپر بانکی",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "نمایش هشدار هنگام شناسایی پیامک، لینک یا فایل APK مخرب روی گوشی"
        }

        val otpChannel = NotificationChannel(
            CHANNEL_OTP_SHIELD,
            "یادآور ایمنی رمز پویا (OTP)",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "هشدار فوری «هرگز کد را در اختیار دیگران نگذارید» هنگام دریافت رمز پویا"
        }

        val vpnChannel = NotificationChannel(
            CHANNEL_VPN_STATUS,
            "وضعیت فیلتر محلی DNS سپر بانکی",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "اعلان ثابت هنگام فعال بودن فیلتر محلی لینک‌های فیشینگ"
        }

        manager.createNotificationChannel(alertsChannel)
        manager.createNotificationChannel(otpChannel)
        manager.createNotificationChannel(vpnChannel)
    }

    fun showThreatWarning(context: Context, title: String, body: String, notificationId: Int) {
        ensureChannels(context)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            notificationId,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(notificationId, notification)
    }

    fun showGroupedDnsBlockWarning(context: Context, domain: String, totalBlocked: Int) {
        ensureChannels(context)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            SUMMARY_DNS_NOTIFICATION_ID,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val childId = 2501 + (domain.hashCode() and 0x3FF)
        val child = NotificationCompat.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("دامنه فیشینگ مسدود شد")
            .setContentText("اتصال به $domain پیش از بارگذاری قطع شد.")
            .setGroup(GROUP_DNS_BLOCKS)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val summary = NotificationCompat.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("سپر DNS سپر بانکی")
            .setContentText("$totalBlocked دامنه مشکوک یا جعلی تاکنون مسدود شده است.")
            .setGroup(GROUP_DNS_BLOCKS)
            .setGroupSummary(true)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(childId, child)
        manager.notify(SUMMARY_DNS_NOTIFICATION_ID, summary)
    }

    fun showOtpHeadsUpWarning(context: Context, senderLabel: String) {
        ensureChannels(context)
        val guidanceIntent = Intent(context, OtpGuidanceActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("sender", senderLabel)
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            4001,
            guidanceIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val body = "پیامک رمز پویا از $senderLabel دریافت شد. هرگز این کد را در اختیار دیگران نگذارید و برای اقدامات احتیاطی سریع (حالت هواپیما / توقف ۳۰ ثانیه‌ای DNS) لمس کنید."
        val notification = NotificationCompat.Builder(context, CHANNEL_OTP_SHIELD)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("هرگز این رمز پویا را در اختیار دیگران نگذارید!")
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(4001, notification)
    }

    fun showPostInstallDangerWarning(
        context: Context,
        appLabel: String,
        packageName: String,
        summary: String
    ) {
        ensureChannels(context)
        val uninstallIntent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        val uninstallPending = PendingIntent.getActivity(
            context,
            (packageName.hashCode() and 0x7FFFFFFF),
            uninstallIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("هشدار پس از نصب: برنامه پرخطر «$appLabel»")
            .setContentText(summary)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$summary\nبرای حذف فوری روی دکمه زیر بزنید."))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(uninstallPending)
            .addAction(android.R.drawable.ic_menu_delete, "حذف فوری برنامه", uninstallPending)
            .build()

        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(3500 + (packageName.hashCode() and 0x3FF), notification)
    }

    fun buildVpnForegroundNotification(context: Context, blockedCount: Int): Notification {
        ensureChannels(context)
        val openIntent = Intent(context, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            context,
            1001,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(context, CHANNEL_VPN_STATUS)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("فیلتر محلی DNS سپر بانکی فعال است")
            .setContentText("بررسی دامنه‌های فیشینگ (IPv4/IPv6) روی گوشی · $blockedCount دامنه مسدود شده")
            .setOngoing(true)
            .setContentIntent(pendingIntent)
            .build()
    }
}
