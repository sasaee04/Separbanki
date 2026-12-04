import CryptoKit
import Foundation

public struct TrustedDomainEntry: Codable, Equatable {
    public let domain: String
    public let entity: String
    public let category: String
}

public struct BrandKeywordEntry: Codable, Equatable {
    public let keyword: String
    public let entity: String
    public let official: String
}

public struct CoreTypoTarget: Codable, Equatable {
    public let label: String
    public let entity: String
    public let official: String
}

public struct UrgencyPatternRule: Codable, Equatable {
    public let id: String
    public let pattern: String
    public let caseInsensitive: Bool
    public let label: String
    public let detail: String
    public let weight: Int
}

public struct ApkPermissionRule: Codable, Equatable {
    public let titleFa: String
    public let riskWeight: Int
    public let reason: String
    public let critical: Bool
}

public struct ThreatRulesBundle: Codable, Equatable {
    public let schemaVersion: Int
    public let version: Int
    public let updatedAt: String
    public let trustedDomains: [TrustedDomainEntry]
    public let brandKeywords: [BrandKeywordEntry]
    public let coreTypoTargets: [CoreTypoTarget]
    public let suspiciousTlds: [String]
    public let shorteners: [String]
    public let urgencyPatterns: [UrgencyPatternRule]
    public let apkPermissionWeights: [String: ApkPermissionRule]
    public let apkBaitRegex: String
}

private final class BundleToken {}

/// Loads shared/rules/rules.v1.json synced into Shared/Resources/ and verifies Ed25519-signed updates.
/// Shared between the main iOS app and the offline ILMessageFilterExtension via App Group UserDefaults.
public enum RulesRepository {
    private static let appGroupId = "group.ir.separbanki.shared"
    private static let cachedRulesKey = "separ_cached_rules_v1_data"
    private static let cachedEtagKey = "separ_cached_rules_v1_etag"
    private static let lock = NSLock()
    private static var cachedBundle: ThreatRulesBundle?

    public static var activeRules: ThreatRulesBundle {
        lock.lock()
        defer { lock.unlock() }
        if let existing = cachedBundle {
            return existing
        }
        let loaded = loadBestAvailableBundle()
        cachedBundle = loaded
        return loaded
    }

    private static func candidateBundles() -> [Bundle] {
        var list: [Bundle] = [Bundle.main, Bundle(for: BundleToken.self)]
        for bundle in Bundle.allBundles where !list.contains(bundle) {
            list.append(bundle)
        }
        return list
    }

    private static func loadResourceData(name: String, ext: String) -> Data? {
        for bundle in candidateBundles() {
            if let url = bundle.url(forResource: name, withExtension: ext) ??
                bundle.url(forResource: name, withExtension: ext, subdirectory: "Resources") {
                if let data = try? Data(contentsOf: url) {
                    return data
                }
            }
        }
        return nil
    }

    private static func loadBestAvailableBundle() -> ThreatRulesBundle {
        let decoder = JSONDecoder()
        guard let bundledData = loadResourceData(name: "rules.v1", ext: "json"),
              let bundled = try? decoder.decode(ThreatRulesBundle.self, from: bundledData),
              bundled.schemaVersion == 1 else {
            fatalError("Bundled rules.v1.json missing or invalid. Run `npm run rules:sync` before building.")
        }

        if let defaults = UserDefaults(suiteName: appGroupId),
           let cachedData = defaults.data(forKey: cachedRulesKey),
           let cached = try? decoder.decode(ThreatRulesBundle.self, from: cachedData),
           cached.schemaVersion == 1,
           cached.version >= bundled.version {
            return cached
        }

        return bundled
    }

    /// Verifies a detached Ed25519 signature (Base64) against a standard SPKI PEM Ed25519 public key.
    public static func verifyEd25519Signature(payload: Data, signatureBase64: String, publicKeyPem: String) -> Bool {
        let strippedPem = publicKeyPem
            .replacingOccurrences(of: "-----BEGIN PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----END PUBLIC KEY-----", with: "")
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()

        guard let spkiData = Data(base64Encoded: strippedPem),
              let sigData = Data(base64Encoded: signatureBase64.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return false
        }

        // Ed25519 SPKI DER is 44 bytes: 12-byte ASN.1 header + 32-byte raw key
        let rawKeyData: Data
        if spkiData.count == 44 {
            rawKeyData = spkiData.suffix(32)
        } else if spkiData.count == 32 {
            rawKeyData = spkiData
        } else {
            return false
        }

        guard let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: rawKeyData) else {
            return false
        }
        return pubKey.isValidSignature(sigData, for: payload)
    }

    /// Non-blocking refresh intended ONLY for the main app (never called from the offline SMS extension).
    public static func refreshInBackground() async {
        guard let baseUrl = Bundle.main.object(forInfoDictionaryKey: "SEPAR_API_BASE_URL") as? String,
              !baseUrl.contains("your-separ-banki-domain"),
              let url = URL(string: "\(baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/")))/api/rules"),
              let pubKeyData = loadResourceData(name: "rules.pub", ext: "pem"),
              let pubKeyPem = String(data: pubKeyData, encoding: .utf8) else {
            return
        }

        let defaults = UserDefaults(suiteName: appGroupId)
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 10
        if let etag = defaults?.string(forKey: cachedEtagKey), !etag.isEmpty {
            request.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }

        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse else { return }
            if http.statusCode == 304 { return }
            guard http.statusCode == 200 else { return }
            guard let sigHeader = http.value(forHTTPHeaderField: "X-Separ-Rules-Signature") else { return }
            guard verifyEd25519Signature(payload: data, signatureBase64: sigHeader, publicKeyPem: pubKeyPem) else {
                return
            }

            let candidate = try JSONDecoder().decode(ThreatRulesBundle.self, from: data)
            let existing = activeRules
            guard candidate.schemaVersion == 1, candidate.version >= existing.version else {
                return
            }

            lock.lock()
            cachedBundle = candidate
            lock.unlock()

            defaults?.set(data, forKey: cachedRulesKey)
            if let etag = http.value(forHTTPHeaderField: "ETag") {
                defaults?.set(etag, forKey: cachedEtagKey)
            }
        } catch {
            // Keep bundled/cached rules on network failure
        }
    }
}
