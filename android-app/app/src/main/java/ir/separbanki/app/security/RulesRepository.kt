package ir.separbanki.app.security

import android.content.Context
import android.os.Build
import ir.separbanki.app.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.File
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.concurrent.TimeUnit

data class CoreTypoTarget(
    val label: String,
    val entity: String,
    val official: String
)

data class UrgencyPatternRule(
    val id: String,
    val regex: Regex,
    val label: String,
    val detail: String,
    val weight: Int
)

data class ApkPermissionRule(
    val titleFa: String,
    val riskWeight: Int,
    val reason: String,
    val critical: Boolean
)

data class ThreatRulesBundle(
    val schemaVersion: Int,
    val version: Int,
    val updatedAt: String,
    val trustedDomains: List<TrustedDomainEntry>,
    val brandKeywords: List<BrandKeywordEntry>,
    val coreTypoTargets: List<CoreTypoTarget>,
    val suspiciousTlds: List<String>,
    val shorteners: List<String>,
    val urgencyPatterns: List<UrgencyPatternRule>,
    val apkPermissionWeights: Map<String, ApkPermissionRule>,
    val apkBaitRegex: Regex
)

/**
 * Loads the single source-of-truth threat rules from shared/rules/rules.v1.json (synced into assets/).
 * Supports non-blocking signed updates from GET /api/rules with Ed25519 verification + monotonic version checks.
 */
object RulesRepository {
    private const val PREFS_NAME = "separ_rules_cache_v1"
    private const val KEY_ETAG = "rules_etag"
    private const val CACHED_RULES_FILE = "cached_rules.v1.json"
    private const val ASSET_RULES = "rules.v1.json"
    private const val ASSET_PUBKEY = "rules.pub.pem"

    @Volatile
    private var currentBundle: ThreatRulesBundle? = null

    @Volatile
    private var bundledPubKeyPem: String? = null

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .build()

    val activeRules: ThreatRulesBundle
        get() {
            currentBundle?.let { return it }
            synchronized(this) {
                currentBundle?.let { return it }
                val loaded = loadFromClasspathResource()
                    ?: throw IllegalStateException("Bundled rules.v1.json not initialized. Call RulesRepository.init(context) first.")
                currentBundle = loaded
                return loaded
            }
        }

    fun init(context: Context) {
        synchronized(this) {
            val appCtx = context.applicationContext
            bundledPubKeyPem = runCatching {
                appCtx.assets.open(ASSET_PUBKEY).bufferedReader(Charsets.UTF_8).use { it.readText() }
            }.getOrNull()

            val bundledRaw = appCtx.assets.open(ASSET_RULES).bufferedReader(Charsets.UTF_8).use { it.readText() }
            val bundled = parseRulesJson(bundledRaw)
            var best = bundled

            val cachedFile = File(appCtx.filesDir, CACHED_RULES_FILE)
            if (cachedFile.exists()) {
                val cached = runCatching { parseRulesJson(cachedFile.readText(Charsets.UTF_8)) }.getOrNull()
                if (cached != null && cached.schemaVersion == 1 && cached.version >= bundled.version) {
                    best = cached
                }
            }
            currentBundle = best
        }
    }

    /**
     * Non-blocking background refresh from GET /api/rules.
     * Verifies Ed25519 detached signature against bundled rules.pub.pem and enforces strictly monotonic version.
     * On API < 33 (where JCA Ed25519 provider is unavailable), fails closed and keeps bundled rules.
     */
    suspend fun refreshInBackground(context: Context): Boolean = withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        val pubPem = bundledPubKeyPem ?: return@withContext false
        if (BuildConfig.API_BASE_URL.contains("your-separ-banki-domain")) {
            return@withContext false
        }

        val prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val cachedEtag = prefs.getString(KEY_ETAG, null)
        val endpoint = BuildConfig.API_BASE_URL.trimEnd('/') + "/api/rules"

        val reqBuilder = Request.Builder().url(endpoint).get()
        if (!cachedEtag.isNullOrBlank()) {
            reqBuilder.header("If-None-Match", cachedEtag)
        }

        try {
            httpClient.newCall(reqBuilder.build()).execute().use { resp ->
                if (resp.code == 304) return@withContext false
                if (!resp.isSuccessful) return@withContext false

                val signatureB64 = resp.header("X-Separ-Rules-Signature") ?: return@withContext false
                val bodyBytes = resp.body?.bytes() ?: return@withContext false

                if (!verifyEd25519Signature(bodyBytes, signatureB64, pubPem)) {
                    return@withContext false
                }

                val candidate = parseRulesJson(bodyBytes.toString(Charsets.UTF_8))
                val existing = activeRules
                if (candidate.schemaVersion != 1 || candidate.version < existing.version) {
                    return@withContext false
                }

                synchronized(this@RulesRepository) {
                    currentBundle = candidate
                }
                File(appCtx.filesDir, CACHED_RULES_FILE).writeBytes(bodyBytes)
                resp.header("ETag")?.let { etag ->
                    prefs.edit().putString(KEY_ETAG, etag).apply()
                }
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    fun verifyEd25519Signature(payloadBytes: ByteArray, signatureBase64: String, publicKeyPem: String): Boolean {
        if (Build.VERSION.SDK_INT in 1..32) {
            // Android JCA supports Ed25519 natively starting on API 33 (Android 13); fail closed below API 33.
            return false
        }
        return try {
            val keyBase64 = publicKeyPem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace(Regex("""\s+"""), "")
            val keyDer = Base64.getDecoder().decode(keyBase64)
            val sigBytes = Base64.getDecoder().decode(signatureBase64.trim())
            val keySpec = X509EncodedKeySpec(keyDer)
            val keyFactory = KeyFactory.getInstance("Ed25519")
            val publicKey = keyFactory.generatePublic(keySpec)
            val verifier = Signature.getInstance("Ed25519")
            verifier.initVerify(publicKey)
            verifier.update(payloadBytes)
            verifier.verify(sigBytes)
        } catch (_: Exception) {
            false
        }
    }

    private fun loadFromClasspathResource(): ThreatRulesBundle? {
        val stream = RulesRepository::class.java.classLoader?.getResourceAsStream(ASSET_RULES) ?: return null
        val text = stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        return parseRulesJson(text)
    }

    fun parseRulesJson(rawJson: String): ThreatRulesBundle {
        val root = JSONObject(rawJson)
        val schemaVersion = root.getInt("schemaVersion")
        require(schemaVersion == 1) { "Unsupported rules schemaVersion: $schemaVersion" }
        val version = root.getInt("version")
        val updatedAt = root.getString("updatedAt")

        val trustedArr = root.getJSONArray("trustedDomains")
        val trustedDomains = buildList(trustedArr.length()) {
            for (i in 0 until trustedArr.length()) {
                val obj = trustedArr.getJSONObject(i)
                add(
                    TrustedDomainEntry(
                        domain = obj.getString("domain").lowercase(),
                        entity = obj.getString("entity"),
                        category = obj.getString("category")
                    )
                )
            }
        }

        val brandArr = root.getJSONArray("brandKeywords")
        val brandKeywords = buildList(brandArr.length()) {
            for (i in 0 until brandArr.length()) {
                val obj = brandArr.getJSONObject(i)
                add(
                    BrandKeywordEntry(
                        keyword = obj.getString("keyword").lowercase(),
                        entity = obj.getString("entity"),
                        official = obj.getString("official")
                    )
                )
            }
        }

        val typoArr = root.getJSONArray("coreTypoTargets")
        val coreTypoTargets = buildList(typoArr.length()) {
            for (i in 0 until typoArr.length()) {
                val obj = typoArr.getJSONObject(i)
                add(
                    CoreTypoTarget(
                        label = obj.getString("label").lowercase(),
                        entity = obj.getString("entity"),
                        official = obj.getString("official")
                    )
                )
            }
        }

        val tldsArr = root.getJSONArray("suspiciousTlds")
        val suspiciousTlds = buildList(tldsArr.length()) {
            for (i in 0 until tldsArr.length()) add(tldsArr.getString(i).lowercase())
        }

        val shortArr = root.getJSONArray("shorteners")
        val shorteners = buildList(shortArr.length()) {
            for (i in 0 until shortArr.length()) add(shortArr.getString(i).lowercase())
        }

        val urgencyArr = root.getJSONArray("urgencyPatterns")
        val urgencyPatterns = buildList(urgencyArr.length()) {
            for (i in 0 until urgencyArr.length()) {
                val obj = urgencyArr.getJSONObject(i)
                val opts = if (obj.optBoolean("caseInsensitive", false)) {
                    setOf(RegexOption.IGNORE_CASE)
                } else {
                    emptySet()
                }
                add(
                    UrgencyPatternRule(
                        id = obj.getString("id"),
                        regex = Regex(obj.getString("pattern"), opts),
                        label = obj.getString("label"),
                        detail = obj.getString("detail"),
                        weight = obj.getInt("weight")
                    )
                )
            }
        }

        val permObj = root.getJSONObject("apkPermissionWeights")
        val apkPermMap = mutableMapOf<String, ApkPermissionRule>()
        val keys = permObj.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            val entry = permObj.getJSONObject(key)
            val rule = ApkPermissionRule(
                titleFa = entry.getString("titleFa"),
                riskWeight = entry.getInt("riskWeight"),
                reason = entry.getString("reason"),
                critical = entry.getBoolean("critical")
            )
            apkPermMap[key] = rule
            apkPermMap["android.permission.$key"] = rule
        }

        val baitRegex = Regex(root.getString("apkBaitRegex"))

        return ThreatRulesBundle(
            schemaVersion = schemaVersion,
            version = version,
            updatedAt = updatedAt,
            trustedDomains = trustedDomains,
            brandKeywords = brandKeywords,
            coreTypoTargets = coreTypoTargets,
            suspiciousTlds = suspiciousTlds,
            shorteners = shorteners,
            urgencyPatterns = urgencyPatterns,
            apkPermissionWeights = apkPermMap,
            apkBaitRegex = baitRegex
        )
    }
}
