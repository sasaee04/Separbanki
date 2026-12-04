package ir.separbanki.app.data

import android.content.Context
import ir.separbanki.app.security.ThreatVerdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class DnsUpstreamPreset(val id: String, val labelFa: String, val defaultServers: List<String>) {
    SYSTEM_ISP("SYSTEM_ISP", "DNS پیش‌فرض سیستم / اپراتور (توصیه‌شده)", emptyList()),
    CLOUDFLARE("CLOUDFLARE", "کلودفلر (1.1.1.1 / 1.0.0.1)", listOf("1.1.1.1", "1.0.0.1")),
    GOOGLE("GOOGLE", "گوگل (8.8.8.8 / 8.8.4.4)", listOf("8.8.8.8", "8.8.4.4")),
    QUAD9("QUAD9", "کواد۹ ضد بدافزار (9.9.9.9)", listOf("9.9.9.9", "149.112.112.112")),
    CUSTOM("CUSTOM", "سرور DNS دلخواه", emptyList());

    companion object {
        fun fromId(raw: String?): DnsUpstreamPreset =
            entries.firstOrNull { it.id == raw } ?: SYSTEM_ISP
    }
}

data class ThreatRecord(
    val id: String,
    val timestamp: String,
    val source: String,
    val title: String,
    val snippet: String,
    val verdict: ThreatVerdict,
    val riskScore: Int
)

/**
 * Local-only SharedPreferences store for user analysis history and security settings.
 * No data is uploaded to any server automatically.
 */
object ThreatHistoryStore {
    private const val PREFS_NAME = "separ_banki_local_store_v1"
    private const val KEY_RECORDS = "records_json"
    private const val KEY_DARK_MODE = "dark_mode"
    private const val KEY_DNS_PRESET = "dns_upstream_preset"
    private const val KEY_CUSTOM_DNS = "custom_dns_ip"
    private const val KEY_OTP_SHIELD = "otp_shield_enabled"
    private const val KEY_OTP_30S_VPN_PAUSE = "otp_30s_vpn_pause_enabled"
    private const val KEY_DISCLOSURE_NOTIF = "disclosure_notif_accepted"
    private const val KEY_DISCLOSURE_VPN = "disclosure_vpn_accepted"
    private const val KEY_DISCLOSURE_A11Y = "disclosure_a11y_accepted"
    private const val MAX_RECORDS = 150

    private val _records = MutableStateFlow<List<ThreatRecord>>(emptyList())
    val records: StateFlow<List<ThreatRecord>> = _records.asStateFlow()

    private val _darkMode = MutableStateFlow(false)
    val darkMode: StateFlow<Boolean> = _darkMode.asStateFlow()

    private val _dnsPreset = MutableStateFlow(DnsUpstreamPreset.SYSTEM_ISP)
    val dnsPreset: StateFlow<DnsUpstreamPreset> = _dnsPreset.asStateFlow()

    private val _customDnsIp = MutableStateFlow("")
    val customDnsIp: StateFlow<String> = _customDnsIp.asStateFlow()

    private val _otpShieldEnabled = MutableStateFlow(true)
    val otpShieldEnabled: StateFlow<Boolean> = _otpShieldEnabled.asStateFlow()

    private val _otp30sVpnPauseEnabled = MutableStateFlow(false)
    val otp30sVpnPauseEnabled: StateFlow<Boolean> = _otp30sVpnPauseEnabled.asStateFlow()

    @Volatile
    private var initialized = false

    fun init(context: Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            _darkMode.value = prefs.getBoolean(KEY_DARK_MODE, false)
            _records.value = parseRecords(prefs.getString(KEY_RECORDS, null))
            _dnsPreset.value = DnsUpstreamPreset.fromId(prefs.getString(KEY_DNS_PRESET, null))
            _customDnsIp.value = prefs.getString(KEY_CUSTOM_DNS, "").orEmpty()
            _otpShieldEnabled.value = prefs.getBoolean(KEY_OTP_SHIELD, true)
            _otp30sVpnPauseEnabled.value = prefs.getBoolean(KEY_OTP_30S_VPN_PAUSE, false)
            initialized = true
        }
    }

    fun addRecord(
        context: Context,
        source: String,
        title: String,
        snippet: String,
        verdict: ThreatVerdict,
        riskScore: Int
    ) {
        init(context)
        val formatter = SimpleDateFormat("yyyy/MM/dd HH:mm", Locale.US)
        val record = ThreatRecord(
            id = "rec-${System.currentTimeMillis()}",
            timestamp = formatter.format(Date()),
            source = source,
            title = title,
            snippet = snippet.take(140),
            verdict = verdict,
            riskScore = riskScore
        )
        val updated = (listOf(record) + _records.value).take(MAX_RECORDS)
        _records.value = updated
        saveRecords(context, updated)
    }

    fun setDarkMode(context: Context, enabled: Boolean) {
        init(context)
        _darkMode.value = enabled
        prefs(context).edit().putBoolean(KEY_DARK_MODE, enabled).apply()
    }

    fun setDnsPreset(context: Context, preset: DnsUpstreamPreset) {
        init(context)
        _dnsPreset.value = preset
        prefs(context).edit().putString(KEY_DNS_PRESET, preset.id).apply()
    }

    fun setCustomDnsIp(context: Context, ip: String) {
        init(context)
        val cleaned = ip.trim()
        _customDnsIp.value = cleaned
        prefs(context).edit().putString(KEY_CUSTOM_DNS, cleaned).apply()
    }

    fun setOtpShieldEnabled(context: Context, enabled: Boolean) {
        init(context)
        _otpShieldEnabled.value = enabled
        prefs(context).edit().putBoolean(KEY_OTP_SHIELD, enabled).apply()
    }

    fun setOtp30sVpnPauseEnabled(context: Context, enabled: Boolean) {
        init(context)
        _otp30sVpnPauseEnabled.value = enabled
        prefs(context).edit().putBoolean(KEY_OTP_30S_VPN_PAUSE, enabled).apply()
    }

    fun isDisclosureAccepted(context: Context, feature: String): Boolean {
        val key = when (feature) {
            "notif" -> KEY_DISCLOSURE_NOTIF
            "vpn" -> KEY_DISCLOSURE_VPN
            "a11y" -> KEY_DISCLOSURE_A11Y
            else -> return false
        }
        return prefs(context).getBoolean(key, false)
    }

    fun markDisclosureAccepted(context: Context, feature: String) {
        val key = when (feature) {
            "notif" -> KEY_DISCLOSURE_NOTIF
            "vpn" -> KEY_DISCLOSURE_VPN
            "a11y" -> KEY_DISCLOSURE_A11Y
            else -> return
        }
        prefs(context).edit().putBoolean(key, true).apply()
    }

    fun clearAll(context: Context) {
        init(context)
        _records.value = emptyList()
        prefs(context).edit().remove(KEY_RECORDS).apply()
    }

    fun exportAsJson(): String {
        val root = JSONObject()
        root.put("product", "سپر بانکی — نسخه اندروید")
        root.put("schemaVersion", 1)
        val arr = JSONArray()
        for (rec in _records.value) {
            arr.put(
                JSONObject().apply {
                    put("id", rec.id)
                    put("timestamp", rec.timestamp)
                    put("source", rec.source)
                    put("title", rec.title)
                    put("snippet", rec.snippet)
                    put("verdict", rec.verdict.name)
                    put("riskScore", rec.riskScore)
                }
            )
        }
        root.put("records", arr)
        return root.toString(2)
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun saveRecords(context: Context, list: List<ThreatRecord>) {
        val arr = JSONArray()
        for (rec in list) {
            arr.put(
                JSONObject().apply {
                    put("id", rec.id)
                    put("timestamp", rec.timestamp)
                    put("source", rec.source)
                    put("title", rec.title)
                    put("snippet", rec.snippet)
                    put("verdict", rec.verdict.name)
                    put("riskScore", rec.riskScore)
                }
            )
        }
        prefs(context).edit().putString(KEY_RECORDS, arr.toString()).apply()
    }

    private fun parseRecords(raw: String?): List<ThreatRecord> {
        if (raw.isNullOrBlank()) return emptyList()
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val verdict = runCatching {
                        ThreatVerdict.valueOf(obj.optString("verdict", "SAFE"))
                    }.getOrDefault(ThreatVerdict.SAFE)
                    add(
                        ThreatRecord(
                            id = obj.optString("id"),
                            timestamp = obj.optString("timestamp"),
                            source = obj.optString("source"),
                            title = obj.optString("title"),
                            snippet = obj.optString("snippet"),
                            verdict = verdict,
                            riskScore = obj.optInt("riskScore", 0)
                        )
                    )
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }
}
