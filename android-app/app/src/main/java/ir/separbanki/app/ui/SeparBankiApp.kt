package ir.separbanki.app.ui

import android.content.Context
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Book
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.network.CloudAnalysisResponse
import ir.separbanki.app.network.CloudAnalyzerClient
import ir.separbanki.app.security.AnalysisResult
import ir.separbanki.app.security.PiiRedactor
import ir.separbanki.app.security.ThreatAnalyzer
import ir.separbanki.app.security.ThreatVerdict
import ir.separbanki.app.service.SeparLocalVpnService
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SeparBankiApp(
    onRequestToggleVpn: (Boolean) -> Unit,
    onPickApkFile: () -> Unit,
    pickedApkResult: AnalysisResult?
) {
    val context = LocalContext.current
    val records by ThreatHistoryStore.records.collectAsState()
    val darkMode by ThreatHistoryStore.darkMode.collectAsState()
    val vpnRunning by SeparLocalVpnService.isRunning.collectAsState()
    val vpnBlocked by SeparLocalVpnService.blockedDomainsCount.collectAsState()

    var selectedTab by remember { mutableIntStateOf(0) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(Icons.Default.Shield, contentDescription = null)
                        Text("سپر بانکی", fontWeight = FontWeight.Bold)
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Dashboard, contentDescription = null) },
                    label = { Text("داشبورد") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Search, contentDescription = null) },
                    label = { Text("تحلیلگر") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Book, contentDescription = null) },
                    label = { Text("آموزش") }
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                    label = { Text("تنظیمات") }
                )
            }
        }
    ) { padding ->
        when (selectedTab) {
            0 -> DashboardScreen(
                modifier = Modifier.padding(padding),
                context = context,
                vpnRunning = vpnRunning,
                vpnBlocked = vpnBlocked,
                onToggleVpn = onRequestToggleVpn,
                recordsCount = records.size,
                dangerousCount = records.count { it.verdict == ThreatVerdict.DANGEROUS }
            )
            1 -> AnalyzerScreen(
                modifier = Modifier.padding(padding),
                context = context,
                onPickApkFile = onPickApkFile,
                pickedApkResult = pickedApkResult
            )
            2 -> EducationScreen(modifier = Modifier.padding(padding))
            3 -> SettingsScreen(
                modifier = Modifier.padding(padding),
                context = context,
                darkMode = darkMode,
                recordsCount = records.size
            )
        }
    }
}

@Composable
private fun DashboardScreen(
    modifier: Modifier,
    context: Context,
    vpnRunning: Boolean,
    vpnBlocked: Int,
    onToggleVpn: (Boolean) -> Unit,
    recordsCount: Int,
    dangerousCount: Int
) {
    val notifEnabled = remember(context) { isNotificationListenerEnabled(context) }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "وضعیت محافظت روی دستگاه (اندروید)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        "تحلیل محلی ۱۰۰٪ روی گوشی شما انجام می‌شود. تا زمانی که خودتان تحلیل ابری را تأیید نکنید، هیچ پیامکی به سرور ارسال نمی‌گردد.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("کل بررسی‌های ثبت‌شده: $recordsCount", fontWeight = FontWeight.SemiBold)
                        Text(
                            "موارد خطرناک: $dangerousCount",
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }

        // Layer 1: Notification Listener
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("۱. سپر اعلان پیامک و پیام‌رسان‌ها", fontWeight = FontWeight.Bold)
                    Text(
                        "پایش محلی پیام‌های پیامک، ایتا، روبیکا، بله، تلگرام و واتساپ روی دستگاه بدون ارسال به سرور.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedButton(onClick = {
                        context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    }) {
                        Text(if (notifEnabled) "دسترسی اعلان فعال است (تنظیمات)" else "فعال‌سازی دسترسی اعلان‌ها")
                    }
                }
            }
        }

        // Layer 2: Rootless Local VPN DNS Filter
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("۲. فیلتر محلی DNS ضد فیشینگ (بدون روت)", fontWeight = FontWeight.Bold)
                        Text(
                            if (vpnRunning) "فعال روی گوشی · $vpnBlocked دامنه جعلی مسدود شده"
                            else "مسدودسازی دامنه‌های جعلی شاپرک و ثنا پیش از باز شدن در مرورگر",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Switch(checked = vpnRunning, onCheckedChange = onToggleVpn)
                }
            }
        }

        // Layer 3: Accessibility APK Guard
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("۳. نگهبان پیش از نصب فایل‌های APK", fontWeight = FontWeight.Bold)
                    Text(
                        "هشدار فوری هنگام باز شدن صفحه نصب فایل‌های مشکوک (یارانه، ثنا، کالابرگ). صرفاً محدود به صفحه Package Installer.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedButton(onClick = {
                        context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                    }) {
                        Text("تنظیمات سرویس دسترسی‌پذیری")
                    }
                }
            }
        }
    }
}

@Composable
private fun AnalyzerScreen(
    modifier: Modifier,
    context: Context,
    onPickApkFile: () -> Unit,
    pickedApkResult: AnalysisResult?
) {
    val scope = rememberCoroutineScope()
    var modeTab by remember { mutableIntStateOf(0) }
    var sender by remember { mutableStateOf("09381249011") }
    var smsText by remember {
        mutableStateOf("اخطار فوری قوه قضاییه: علیه شما شکواییه ثبت شده است. ظرف ۲ ساعت وارد https://adliran-sana.top/view شوید.")
    }
    var urlInput by remember { mutableStateOf("https://shaparak-ir.xyz/payment/card") }

    var localResult by remember { mutableStateOf<AnalysisResult?>(null) }
    var showConsentDialog by remember { mutableStateOf(false) }
    var cloudLoading by remember { mutableStateOf(false) }
    var cloudResult by remember { mutableStateOf<CloudAnalysisResponse?>(null) }
    var cloudError by remember { mutableStateOf<String?>(null) }

    val displayedResult = if (modeTab == 2 && pickedApkResult != null) pickedApkResult else localResult

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            TabRow(selectedTabIndex = modeTab) {
                Tab(selected = modeTab == 0, onClick = { modeTab = 0 }, text = { Text("پیامک") })
                Tab(selected = modeTab == 1, onClick = { modeTab = 1 }, text = { Text("لینک") })
                Tab(selected = modeTab == 2, onClick = { modeTab = 2 }, text = { Text("فایل APK") })
            }
        }

        item {
            when (modeTab) {
                0 -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = sender,
                        onValueChange = { sender = it },
                        label = { Text("شماره یا نام فرستنده") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = smsText,
                        onValueChange = { smsText = it },
                        label = { Text("متن پیامک مشکوک") },
                        minLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = {
                            val res = ThreatAnalyzer.analyzeSms(smsText, sender)
                            localResult = res
                            cloudResult = null
                            cloudError = null
                            val redacted = PiiRedactor.redact(smsText, sender)
                            ThreatHistoryStore.addRecord(
                                context, "تحلیلگر پیامک", res.headline,
                                redacted.redactedText, res.verdict, res.riskScore
                            )
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("تحلیل محلی روی گوشی")
                    }
                }

                1 -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it },
                        label = { Text("آدرس لینک یا درگاه پرداخت") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = {
                            val res = ThreatAnalyzer.analyzeUrl(urlInput)
                            localResult = res
                            cloudResult = null
                            cloudError = null
                            ThreatHistoryStore.addRecord(
                                context, "بازرس لینک", res.headline,
                                urlInput, res.verdict, res.riskScore
                            )
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("بررسی محلی لینک")
                    }
                }

                2 -> Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "یک فایل APK از حافظه گوشی انتخاب کنید تا هش واقعی SHA-256 و مجوزهای آن به‌صورت کامل روی دستگاه بررسی شود.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Button(onClick = onPickApkFile, modifier = Modifier.fillMaxWidth()) {
                        Text("انتخاب فایل APK و محاسبه SHA-256")
                    }
                }
            }
        }

        if (displayedResult != null) {
            item {
                val containerColor = when (displayedResult.verdict) {
                    ThreatVerdict.DANGEROUS -> Color(0x22DC2626)
                    ThreatVerdict.SUSPICIOUS -> Color(0x22D97706)
                    ThreatVerdict.SAFE -> Color(0x22059669)
                }
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = containerColor)
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "${displayedResult.verdict.labelFa} · امتیاز ریسک ${displayedResult.riskScore}/100",
                            fontWeight = FontWeight.Bold
                        )
                        Text(displayedResult.headline, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text(displayedResult.summary, style = MaterialTheme.typography.bodyMedium)
                        displayedResult.sha256Hex?.let { hash ->
                            Text("SHA-256: $hash", style = MaterialTheme.typography.labelSmall)
                        }
                        Text(
                            "توصیه: ${displayedResult.recommendedAction}",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(Modifier.height(4.dp))
                        OutlinedButton(
                            enabled = !cloudLoading,
                            onClick = { showConsentDialog = true }
                        ) {
                            Text(if (cloudLoading) "در حال تحلیل ابری..." else "تحلیل عمیق ابری (اختیاری و سانسورشده)")
                        }
                    }
                }
            }
        }

        if (cloudError != null) {
            item {
                Text(cloudError!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
        }

        if (cloudResult != null) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("نتیجه تحلیل عمیق ابری (با رضایت شما)", fontWeight = FontWeight.Bold)
                        Text("${cloudResult!!.headline} (${cloudResult!!.riskScore}/100)")
                        Text(cloudResult!!.summary, style = MaterialTheme.typography.bodySmall)
                        Text("توصیه: ${cloudResult!!.recommendedAction}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }

    if (showConsentDialog) {
        val preview = remember(smsText, sender) { PiiRedactor.redact(smsText, sender) }
        AlertDialog(
            onDismissRequest = { showConsentDialog = false },
            title = { Text("تأیید ارسال به تحلیل عمیق ابری") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "پیش از ارسال، اطلاعات شخصی (شماره کارت، شبا، تلفن، کد ملی، رمز پویا، مبالغ و نام‌ها) روی گوشی شما حذف می‌شوند و لینک‌ها سالم می‌مانند."
                    )
                    if (modeTab == 0) {
                        Text(
                            "متن سانسورشده (${preview.totalRedactions} مورد حذف شد):\n${preview.redactedText}",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    showConsentDialog = false
                    cloudLoading = true
                    cloudError = null
                    scope.launch {
                        val res = when (modeTab) {
                            0 -> CloudAnalyzerClient.analyzeRedactedSms(smsText, sender)
                            1 -> CloudAnalyzerClient.analyzeUrl(urlInput)
                            else -> CloudAnalyzerClient.analyzeApkMetadata(
                                apkName = pickedApkResult?.headline ?: "unknown.apk",
                                packageName = "apk.file",
                                permissions = emptyList(),
                                sha256 = pickedApkResult?.sha256Hex
                            )
                        }
                        res.onSuccess { cloudResult = it }
                            .onFailure { cloudError = it.message }
                        cloudLoading = false
                    }
                }) {
                    Text("تأیید و ارسال")
                }
            },
            dismissButton = {
                TextButton(onClick = { showConsentDialog = false }) {
                    Text("انصراف (تحلیل محلی)")
                }
            }
        )
    }
}

@Composable
private fun EducationScreen(modifier: Modifier) {
    val lessons = remember {
        listOf(
            "ابلاغیه جعلی ثنا" to "قوه قضاییه هرگز از شماره شخصی (09xx) لینک با پسوند .top یا .xyz نمی‌فرستد. سامانه رسمی فقط adliran.ir است.",
            "یارانه و سهام عدالت" to "پیامک‌های وعده واریز یا تهدید به قطع یارانه همراه لینک غیررسمی یا فایل APK همگی کلاهبرداری هستند. منبع رسمی: my.gov.ir.",
            "درگاه جعلی شاپرک" to "تنها درگاه قانونی ایران دقیقاً به .shaparak.ir ختم می‌شود و قفل HTTPS دارد. هرگز روی لینک کوتاه‌شده اطلاعات کارت وارد نکنید.",
            "بدافزارهای APK در پیام‌رسان‌ها" to "فایل‌های APK ارسالی در ایتا، روبیکا و تلگرام که مجوز READ_SMS یا Accessibility می‌خواهند، برای سرقت رمز پویا ساخته شده‌اند."
        )
    }
    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        items(lessons) { (title, body) ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(title, fontWeight = FontWeight.Bold)
                    Text(body, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    modifier: Modifier,
    context: Context,
    darkMode: Boolean,
    recordsCount: Int
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text("حالت شب (Dark Mode)", fontWeight = FontWeight.Bold)
                    Text("کاهش خستگی چشم در محیط‌های کم‌نور", style = MaterialTheme.typography.bodySmall)
                }
                Switch(
                    checked = darkMode,
                    onCheckedChange = { ThreatHistoryStore.setDarkMode(context, it) }
                )
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("مدیریت داده‌های محلی", fontWeight = FontWeight.Bold)
                Text("تعداد رکوردهای ذخیره‌شده روی گوشی: $recordsCount", style = MaterialTheme.typography.bodySmall)
                OutlinedButton(onClick = { ThreatHistoryStore.clearAll(context) }) {
                    Text("حذف تمام تاریخچه محلی")
                }
            }
        }
    }
}

private fun isNotificationListenerEnabled(context: Context): Boolean {
    val flat = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners") ?: return false
    return flat.contains(context.packageName)
}
