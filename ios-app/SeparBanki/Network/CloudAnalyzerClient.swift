import Foundation

public struct CloudAnalysisResponse: Decodable {
    public let verdict: String
    public let riskScore: Int
    public let headline: String
    public let summary: String
    public let recommendedAction: String
}

private struct SessionMintResponse: Decodable {
    let token: String
    let expiresInSeconds: Int
}

private actor SessionTokenCache {
    private var token: String?
    private var expiresAt: Date = .distantPast

    func validToken() -> String? {
        if let token, Date() < expiresAt.addingTimeInterval(-15) {
            return token
        }
        return nil
    }

    func store(token: String, ttlSeconds: Int) {
        self.token = token
        self.expiresAt = Date().addingTimeInterval(TimeInterval(ttlSeconds))
    }

    func clear() {
        token = nil
        expiresAt = .distantPast
    }
}

/// Optional per-request HTTPS client calling Separ Banki Express backend (/api/analyze-threat).
/// - Always strips PII locally via PiiRedactor and sets consentConfirmed = true.
/// - Mints a short-lived X-Separ-Client HMAC session token via POST /api/session and keeps it in RAM only.
public enum CloudAnalyzerClient {
    private static let tokenCache = SessionTokenCache()

    private static var baseUrl: String {
        ((Bundle.main.object(forInfoDictionaryKey: "SEPAR_API_BASE_URL") as? String)
            ?? "https://your-separ-banki-domain.ir")
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    /// Optional speed-bump key matching server MOBILE_APP_SECRET (honestly not a true secret on a client).
    private static var mobileAppKey: String {
        (Bundle.main.object(forInfoDictionaryKey: "SEPAR_MOBILE_APP_KEY") as? String) ?? ""
    }

    public static func analyzeRedactedSms(message: String, sender: String) async throws -> CloudAnalysisResponse {
        let redacted = PiiRedactor.redact(text: message, sender: sender)
        let payload: [String: Any] = [
            "mode": "sms",
            "content": redacted.redactedText,
            "sender": redacted.redactedSender,
            "channel": "پیامک",
            "consentConfirmed": true
        ]
        return try await postAuthenticated(payload: payload, retried: false)
    }

    public static func analyzeUrl(_ url: String) async throws -> CloudAnalysisResponse {
        let payload: [String: Any] = [
            "mode": "url",
            "content": url.trimmingCharacters(in: .whitespacesAndNewlines),
            "consentConfirmed": true
        ]
        return try await postAuthenticated(payload: payload, retried: false)
    }

    private static func obtainSessionToken(forceRefresh: Bool) async throws -> String {
        if !forceRefresh, let cached = await tokenCache.validToken() {
            return cached
        }
        guard let url = URL(string: "\(baseUrl)/api/session") else {
            throw URLError(.badURL)
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 15
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !mobileAppKey.isEmpty {
            request.setValue(mobileAppKey, forHTTPHeaderField: "X-Separ-App-Key")
        }
        request.httpBody = try JSONSerialization.data(withJSONObject: ["clientType": "ios"])

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            let errMsg = extractError(data) ?? "دریافت نشست موقت تحلیل ابری ناموفق بود."
            throw NSError(domain: "SeparBanki", code: (response as? HTTPURLResponse)?.statusCode ?? 500, userInfo: [NSLocalizedDescriptionKey: errMsg])
        }
        let decoded = try JSONDecoder().decode(SessionMintResponse.self, from: data)
        await tokenCache.store(token: decoded.token, ttlSeconds: decoded.expiresInSeconds)
        return decoded.token
    }

    private static func postAuthenticated(payload: [String: Any], retried: Bool) async throws -> CloudAnalysisResponse {
        let token = try await obtainSessionToken(forceRefresh: retried)
        guard let url = URL(string: "\(baseUrl)/api/analyze-threat") else {
            throw URLError(.badURL)
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(token, forHTTPHeaderField: "X-Separ-Client")
        request.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, http.statusCode == 401, !retried {
            await tokenCache.clear()
            return try await postAuthenticated(payload: payload, retried: true)
        }

        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            let errMsg = extractError(data) ?? "امکان دریافت تحلیل ابری در این لحظه وجود نداشت."
            throw NSError(
                domain: "SeparBanki",
                code: (response as? HTTPURLResponse)?.statusCode ?? 500,
                userInfo: [NSLocalizedDescriptionKey: errMsg]
            )
        }
        return try JSONDecoder().decode(CloudAnalysisResponse.self, from: data)
    }

    private static func extractError(_ data: Data) -> String? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let msg = obj["error"] as? String, !msg.isEmpty else {
            return nil
        }
        return msg
    }
}
