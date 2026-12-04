package ir.separbanki.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import ir.separbanki.app.MainActivity

object AlertNotifier {
    const val CHANNEL_ALERTS = "separ_phishing_alerts"
    const val CHANNEL_VPN_STATUS = "separ_vpn_foreground"

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val alertsChannel = NotificationChannel(
            CHANNEL_ALERTS,
            "هشدارهای فوری ضد فیشینگ سپر بانکی",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "نمایش هشدار هنگام شناسایی پیامک، لینک یا فایل APK مخرب روی گوشی"
        }

        val vpnChannel = NotificationChannel(
            CHANNEL_VPN_STATUS,
            "وضعیت فیلتر محلی DNS سپر بانکی",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "اعلان ثابت هنگام فعال بودن فیلتر محلی لینک‌های فیشینگ"
        }

        manager.createNotificationChannel(alertsChannel)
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
            .setContentText("بررسی دامنه‌های فیشینگ روی گوشی · $blockedCount دامنه مسدود شده")
            .setOngoing(true)
            .setContentIntent(pendingIntent)
            .build()
    }
}
