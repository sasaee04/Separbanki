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
 * Local-only SharedPreferences store for user analysis history and UI preferences.
 * No data is uploaded to any server automatically.
 */
object ThreatHistoryStore {
    private const val PREFS_NAME = "separ_banki_local_store_v1"
    private const val KEY_RECORDS = "records_json"
    private const val KEY_DARK_MODE = "dark_mode"
    private const val MAX_RECORDS = 150

    private val _records = MutableStateFlow<List<ThreatRecord>>(emptyList())
    val records: StateFlow<List<ThreatRecord>> = _records.asStateFlow()

    private val _darkMode = MutableStateFlow(false)
    val darkMode: StateFlow<Boolean> = _darkMode.asStateFlow()

    @Volatile
    private var initialized = false

    fun init(context: Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            _darkMode.value = prefs.getBoolean(KEY_DARK_MODE, false)
            _records.value = parseRecords(prefs.getString(KEY_RECORDS, null))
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
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_DARK_MODE, enabled)
            .apply()
    }

    fun clearAll(context: Context) {
        init(context)
        _records.value = emptyList()
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_RECORDS)
            .apply()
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
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_RECORDS, arr.toString())
            .apply()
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
