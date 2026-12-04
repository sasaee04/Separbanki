import IdentityLookup

/// Offline iOS SMS Filter Extension (ILMessageFilterExtension).
/// Apple guarantees offline extensions have zero network access: SMS text never leaves the iPhone.
final class MessageFilterExtension: ILMessageFilterExtension {}

extension MessageFilterExtension: ILMessageFilterQueryHandling {
    func handle(
        _ queryRequest: ILMessageFilterQueryRequest,
        context: ILMessageFilterExtensionContext,
        completion: @escaping (ILMessageFilterQueryResponse) -> Void
    ) {
        let response = ILMessageFilterQueryResponse()
        let sender = queryRequest.sender ?? ""
        let body = queryRequest.messageBody ?? ""

        let analysis = ThreatAnalyzer.analyzeSms(message: body, sender: sender)
        if analysis.verdict == .dangerous || analysis.riskScore >= 60 {
            response.action = .junk
        } else {
            response.action = .allow
        }

        completion(response)
    }
}
