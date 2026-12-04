import Foundation

public struct CloudAnalysisResponse: Decodable {
    public let verdict: String
    public let riskScore: Int
    public let headline: String
    public let summary: String
    public let recommendedAction: String
}

/// Optional per-request HTTPS client calling Separ Banki Express backend (/api/analyze-threat).
/// Always strips PII locally via PiiRedactor and sets consentConfirmed = true.
public enum CloudAnalyzerClient {
    private static var baseUrl: String {
        (Bundle.main.object(forInfoDictionaryKey: "SEPAR_API_BASE_URL") as? String)
            ?? "https://your-separ-banki-domain.ir"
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
        return try await post(payload: payload)
    }

    public static func analyzeUrl(_ url: String) async throws -> CloudAnalysisResponse {
        let payload: [String: Any] = [
            "mode": "url",
            "content": url.trimmingCharacters(in: .whitespacesAndNewlines),
            "consentConfirmed": true
        ]
        return try await post(payload: payload)
    }

    private static func post(payload: [String: Any]) async throws -> CloudAnalysisResponse {
        guard let url = URL(string: "\(baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/")))/api/analyze-threat") else {
            throw URLError(.badURL)
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw NSError(
                domain: "SeparBanki",
                code: (response as? HTTPURLResponse)?.statusCode ?? 500,
                userInfo: [NSLocalizedDescriptionKey: "امکان دریافت تحلیل ابری در این لحظه وجود نداشت."]
            )
        }
        return try JSONDecoder().decode(CloudAnalysisResponse.self, from: data)
    }
}
