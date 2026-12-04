package ir.separbanki.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import ir.separbanki.app.data.ThreatHistoryStore
import ir.separbanki.app.security.AnalysisResult
import ir.separbanki.app.security.RulesRepository
import ir.separbanki.app.security.ThreatAnalyzer
import ir.separbanki.app.service.AlertNotifier
import ir.separbanki.app.service.SeparLocalVpnService
import ir.separbanki.app.ui.SeparBankiApp
import ir.separbanki.app.ui.theme.SeparBankiTheme
import kotlinx.coroutines.launch
import java.io.File

class MainActivity : ComponentActivity() {

    private val pickedApkResult = mutableStateOf<AnalysisResult?>(null)

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* User decision respected */ }

    private val apkPickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            inspectSelectedApk(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ThreatHistoryStore.init(this)
        RulesRepository.init(this)
        AlertNotifier.ensureChannels(this)

        // Non-blocking signed rule bundle refresh (fails closed to bundled rules if offline or unsigned)
        lifecycleScope.launch {
            RulesRepository.refreshInBackground(applicationContext)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            val darkMode by ThreatHistoryStore.darkMode.collectAsState()
            SeparBankiTheme(darkTheme = darkMode) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                    SeparBankiApp(
                        onRequestToggleVpn = { enable ->
                            if (enable) requestLocalVpnStart() else stopVpnService()
                        },
                        onPickApkFile = {
                            apkPickerLauncher.launch(
                                arrayOf("application/vnd.android.package-archive", "*/*")
                            )
                        },
                        pickedApkResult = pickedApkResult.value
                    )
                }
            }
        }
    }

    private fun requestLocalVpnStart() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, SeparLocalVpnService::class.java).apply {
            action = SeparLocalVpnService.ACTION_START
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, SeparLocalVpnService::class.java).apply {
            action = SeparLocalVpnService.ACTION_STOP
        }
        startService(intent)
    }

    private fun inspectSelectedApk(uri: Uri) {
        try {
            val sha256 = contentResolver.openInputStream(uri)?.use { stream ->
                ThreatAnalyzer.sha256(stream)
            }

            // Copy to cache briefly to inspect AndroidManifest requestedPermissions via PackageManager
            val tempApk = File(cacheDir, "inspect_${System.currentTimeMillis()}.apk")
            contentResolver.openInputStream(uri)?.use { input ->
                tempApk.outputStream().use { out -> input.copyTo(out) }
            }

            val pkgInfo = packageManager.getPackageArchiveInfo(
                tempApk.absolutePath,
                PackageManager.GET_PERMISSIONS
            )
            val perms = pkgInfo?.requestedPermissions?.toList().orEmpty()
            val pkgName = pkgInfo?.packageName ?: "unknown.package"
            val displayName = uri.lastPathSegment?.substringAfterLast('/') ?: pkgName
            tempApk.delete()

            val result = ThreatAnalyzer.analyzeApk(
                appName = displayName,
                packageName = pkgName,
                permissions = perms,
                sha256Hex = sha256
            )
            pickedApkResult.value = result
            ThreatHistoryStore.addRecord(
                context = this,
                source = "اسکنر APK",
                title = result.headline,
                snippet = "$displayName · sha256:${sha256?.take(16) ?: "n/a"}",
                verdict = result.verdict,
                riskScore = result.riskScore
            )
        } catch (_: Exception) {
            // Gracefully ignore unreadable URI
        }
    }
}
