package ir.separbanki.app.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import ir.separbanki.app.ui.theme.SeparBankiTheme

/**
 * Full-screen Persian warning shown when SeparApkGuardAccessibilityService detects
 * a suspicious bait APK on Android's Package Installer screen.
 */
class ApkWarningActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val detectedSnippet = intent.getStringExtra("detected_snippet").orEmpty()

        setContent {
            SeparBankiTheme(darkTheme = false) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                    Surface(
                        modifier = Modifier.fillMaxSize(),
                        color = Color(0xFFFEF2F2)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(24.dp),
                            verticalArrangement = Arrangement.Center,
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(
                                imageVector = Icons.Default.Warning,
                                contentDescription = null,
                                tint = Color(0xFFDC2626),
                                modifier = Modifier.padding(bottom = 12.dp)
                            )
                            Text(
                                text = "توقف کنید! احتمال بدافزار سرقت بانکی",
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                                color = Color(0xFF991B1B)
                            )
                            Spacer(Modifier.height(12.dp))
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(containerColor = Color.White)
                            ) {
                                Column(
                                    modifier = Modifier.padding(16.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        "فایل APK در حال نصب دارای عنوان فریبنده (مانند یارانه، ابلاغیه ثنا، سهام عدالت یا بسته پستی) است. بدافزارهای سرقت رمز پویا اغلب با این عناوین در پیام‌رسان‌ها پخش می‌شوند.",
                                        style = MaterialTheme.typography.bodyMedium
                                    )
                                    if (detectedSnippet.isNotBlank()) {
                                        Text(
                                            "متن مشاهده‌شده روی صفحه نصب:\n$detectedSnippet",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = Color(0xFF475569)
                                        )
                                    }
                                    Text(
                                        "نکته صادقانه: اندروید اجازه مسدودسازی پنهان نصب را به هیچ اپلیکیشنی نمی‌دهد. سپر بانکی با دکمه بازگشت شما را از صفحه نصب خارج کرد؛ لطفاً فایل APK را حذف کنید و اگر نصب شد، هشدار حذف فوری پس از نصب را دنبال کنید.",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = Color(0xFF64748B)
                                    )
                                }
                            }
                            Spacer(Modifier.height(20.dp))
                            Button(
                                onClick = { finish() },
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626))
                            ) {
                                Text("متوجه شدم — بستن هشدار")
                            }
                        }
                    }
                }
            }
        }
    }
}
