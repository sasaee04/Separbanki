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
 * - Always enforces client-side PII redaction and explicit consentConfirmed=true.
 * - Obtains a short-lived HMAC-signed X-Separ-Client session token from POST /api/session
 *   and stores it in RAM only (never persisted to SharedPreferences).
 * - If MOBILE_APP_KEY is set at build time, it is sent as X-Separ-App-Key (honestly a speed bump,
 *   not a true secret on a client device).
 */
object CloudAnalyzerClient {
    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    @Volatile
    private var cachedToken: String? = null

    @Volatile
    private var cachedTokenExpiresAtMs: Long = 0L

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
        executeAuthenticatedRequest(body)
    }

    suspend fun analyzeUrl(url: String): Result<CloudAnalysisResponse> = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("mode", "url")
            put("content", url.trim())
            put("consentConfirmed", true)
        }
        executeAuthenticatedRequest(body)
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
        executeAuthenticatedRequest(body)
    }

    private fun obtainSessionToken(forceRefresh: Boolean = false): String {
        val now = System.currentTimeMillis()
        val existing = cachedToken
        if (!forceRefresh && existing != null && now < cachedTokenExpiresAtMs - 15_000L) {
            return existing
        }

        val sessionUrl = BuildConfig.API_BASE_URL.trimEnd('/') + "/api/session"
        val body = JSONObject().apply {
            put("clientType", "android")
        }
        val reqBuilder = Request.Builder()
            .url(sessionUrl)
            .post(body.toString().toRequestBody(jsonMediaType))

        if (BuildConfig.MOBILE_APP_KEY.isNotBlank()) {
            reqBuilder.header("X-Separ-App-Key", BuildConfig.MOBILE_APP_KEY)
        }

        client.newCall(reqBuilder.build()).execute().use { response ->
            val text = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                val errMsg = runCatching { JSONObject(text).optString("error") }
                    .getOrNull()
                    .orEmpty()
                    .ifBlank { "دریافت نشست موقت تحلیل ابری ناموفق بود (کد ${response.code})." }
                throw IllegalStateException(errMsg)
            }
            val json = JSONObject(text)
            val token = json.optString("token")
            val ttlSec = json.optLong("expiresInSeconds", 900L)
            if (token.isBlank()) {
                throw IllegalStateException("توکن نشست معتبر از سرور دریافت نشد.")
            }
            cachedToken = token
            cachedTokenExpiresAtMs = System.currentTimeMillis() + ttlSec * 1000L
            return token
        }
    }

    private fun executeAuthenticatedRequest(payload: JSONObject, retried: Boolean = false): Result<CloudAnalysisResponse> {
        return try {
            val token = obtainSessionToken(forceRefresh = retried)
            val endpoint = BuildConfig.API_BASE_URL.trimEnd('/') + "/api/analyze-threat"
            val request = Request.Builder()
                .url(endpoint)
                .header("X-Separ-Client", token)
                .post(payload.toString().toRequestBody(jsonMediaType))
                .build()

            client.newCall(request).execute().use { response ->
                if (response.code == 401 && !retried) {
                    cachedToken = null
                    cachedTokenExpiresAtMs = 0L
                    return executeAuthenticatedRequest(payload, retried = true)
                }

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
        } catch (e: IllegalStateException) {
            Result.failure(e)
        } catch (_: Exception) {
            Result.failure(
                IllegalStateException("خطا در اتصال به سرور ابری. لطفاً آدرس API_BASE_URL و اینترنت را بررسی کنید.")
            )
        }
    }
}
