package ir.separbanki.app.ui

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.service.SeparLocalVpnService
import ir.separbanki.app.ui.theme.SeparBankiTheme

/**
 * Honest, limited OTP Shield quick-action screen.
 * Android does not allow normal apps to freeze arbitrary background apps or cut existing sockets
 * on SMS receipt. This screen provides honest guidance, one-tap links to Airplane Mode / Data Saver,
 * and an optional opt-in 30-second local VPN DNS pause for non-official domains.
 */
class OtpGuidanceActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ThreatHistoryStore.init(this)
        val sender = intent.getStringExtra("sender").orEmpty()

        setContent {
            SeparBankiTheme(darkTheme = ThreatHistoryStore.darkMode.value) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                    Surface(modifier = Modifier.fillMaxSize()) {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(20.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Text(
                                "یادآور ایمنی رمز پویا (OTP)",
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold
                            )
                            if (sender.isNotBlank()) {
                                Text(
                                    "پیامک رمز پویا از: $sender",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier.padding(16.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text("۱. هرگز این کد را برای هیچ‌کس (حتی کارمند بانک یا پلیس) نخوانید و ارسال نکنید.")
                                    Text("۲. پیش از وارد کردن رمز پویا، آدرس درگاه پرداخت را با پسوند دقیق .shaparak.ir و قفل HTTPS بررسی کنید.")
                                    Text(
                                        "محدودیت صادقانه اندروید: سپر بانکی نمی‌تواند دسترسی اینترنت اپلیکیشن‌های دیگر را بدون روت به‌صورت کامل قطع کند یا اتصال‌های باز را ببندد؛ اما می‌توانید در مواقع مشکوک سریعاً حالت هواپیما یا محدودیت داده را فعال کنید.",
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                }
                            }

                            Button(
                                onClick = {
                                    runCatching { startActivity(Intent(Settings.ACTION_AIRPLANE_MODE_SETTINGS)) }
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("باز کردن تنظیمات حالت هواپیما (قطع فوری شبکه)")
                            }

                            OutlinedButton(
                                onClick = {
                                    runCatching { startActivity(Intent(Settings.ACTION_DATA_SAVER_SETTINGS)) }
                                        .onFailure {
                                            runCatching { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
                                        }
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("باز کردن تنظیمات صرفه‌جویی داده (Data Saver)")
                            }

                            if (ThreatHistoryStore.otp30sVpnPauseEnabled.value && SeparLocalVpnService.isRunning.value) {
                                OutlinedButton(
                                    onClick = {
                                        val pauseIntent = Intent(this@OtpGuidanceActivity, SeparLocalVpnService::class.java).apply {
                                            action = SeparLocalVpnService.ACTION_OTP_PAUSE_30S
                                        }
                                        ContextCompat.startForegroundService(this@OtpGuidanceActivity, pauseIntent)
                                        finish()
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("توقف ۳۰ ثانیه‌ای درخواست‌های DNS غیرایرانی (اختیاری)")
                                }
                            }

                            Spacer(Modifier.height(8.dp))
                            OutlinedButton(
                                onClick = { finish() },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("بستن")
                            }
                        }
                    }
                }
            }
        }
    }
}
