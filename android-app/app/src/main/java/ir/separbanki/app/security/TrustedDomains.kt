package ir.separbanki.app.security

data class TrustedDomainEntry(
    val domain: String,
    val entity: String,
    val category: String
)

data class BrandKeywordEntry(
    val keyword: String,
    val entity: String,
    val official: String
)

/**
 * Facade over RulesRepository.activeRules so trusted domains and brand keywords
 * always stay in sync with shared/rules/rules.v1.json.
 */
object TrustedDomains {
    val officialDomains: List<TrustedDomainEntry>
        get() = RulesRepository.activeRules.trustedDomains

    val brandKeywords: List<BrandKeywordEntry>
        get() = RulesRepository.activeRules.brandKeywords

    fun findOfficialEntity(hostname: String): String? {
        val clean = hostname.lowercase().removePrefix("www.")
        return officialDomains.firstOrNull { entry ->
            clean == entry.domain || clean.endsWith(".${entry.domain}")
        }?.entity
    }
}
