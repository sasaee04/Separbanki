package ir.separbanki.app.network

import ir.separbanki.app.BuildConfig
import ir.separbanki.app.security.PiiRedactor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class CloudAnalysisResponse(
    val verdict: String,
    val riskScore: Int,
    val headline: String,
    val summary: String,
    val recommendedAction: String
)

/**
 * Optional, opt-in per-request client for the Separ Banki Express backend (/api/analyze-threat).
 * Always enforces client-side PII redaction and explicit consentConfirmed=true.
 */
object CloudAnalyzerClient {
    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    suspend fun analyzeRedactedSms(
        rawMessage: String,
        rawSender: String,
        channel: String = "پیامک"
    ): Result<CloudAnalysisResponse> = withContext(Dispatchers.IO) {
        val redacted = PiiRedactor.redact(rawMessage, rawSender)
        val body = JSONObject().apply {
            put("mode", "sms")
            put("content", redacted.redactedText)
            put("sender", redacted.redactedSender)
            put("channel", channel)
            put("consentConfirmed", true)
        }
        executeRequest(body)
    }

    suspend fun analyzeUrl(url: String): Result<CloudAnalysisResponse> = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("mode", "url")
            put("content", url.trim())
            put("consentConfirmed", true)
        }
        executeRequest(body)
    }

    suspend fun analyzeApkMetadata(
        apkName: String,
        packageName: String,
        permissions: List<String>,
        sha256: String?
    ): Result<CloudAnalysisResponse> = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("mode", "apk")
            put("apkName", apkName.trim())
            put("packageName", packageName.trim())
            put("permissions", JSONArray(permissions))
            if (!sha256.isNullOrBlank()) put("sha256", sha256)
            put("consentConfirmed", true)
        }
        executeRequest(body)
    }

    private fun executeRequest(payload: JSONObject): Result<CloudAnalysisResponse> {
        return try {
            val endpoint = BuildConfig.API_BASE_URL.trimEnd('/') + "/api/analyze-threat"
            val request = Request.Builder()
                .url(endpoint)
                .post(payload.toString().toRequestBody(jsonMediaType))
                .build()

            client.newCall(request).execute().use { response ->
                val text = response.body?.string().orEmpty()
                if (!response.isSuccessful) {
                    val errMsg = runCatching { JSONObject(text).optString("error") }
                        .getOrNull()
                        .orEmpty()
                        .ifBlank { "ارتباط با سرور تحلیل ابری برقرار نشد (کد ${response.code})." }
                    return Result.failure(IllegalStateException(errMsg))
                }
                val json = JSONObject(text)
                Result.success(
                    CloudAnalysisResponse(
                        verdict = json.optString("verdict", "suspicious"),
                        riskScore = json.optInt("riskScore", 50),
                        headline = json.optString("headline", "نتیجه تحلیل ابری"),
                        summary = json.optString("summary", ""),
                        recommendedAction = json.optString("recommendedAction", "")
                    )
                )
            }
        } catch (e: Exception) {
            Result.failure(
                IllegalStateException("خطا در اتصال به سرور ابری. لطفاً آدرس API_BASE_URL و اینترنت را بررسی کنید.")
            )
        }
    }
}
