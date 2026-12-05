import KeePassXCKit
import SafariServices

/// Receives messages from the Safari web extension and forwards them to KeePassXC.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {

    /// Carries the non-Sendable request and context into the background queue.
    /// Both are only used once, on that queue, to complete the request.
    private struct PendingRequest: @unchecked Sendable {
        let request: [String: Any]
        let context: NSExtensionContext
    }

    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey]

        guard let request = message as? [String: Any] else {
            Self.complete(context, response: ["action": "", "error": "invalid message", "errorCode": "5"])
            return
        }

        let pending = PendingRequest(request: request, context: context)
        DispatchQueue.global(qos: .userInitiated).async {
            let response = NativeBridge.forward(pending.request)
            Self.complete(pending.context, response: response)
        }
    }

    private static func complete(_ context: NSExtensionContext, response: [String: Any]) {
        let responseItem = NSExtensionItem()
        responseItem.userInfo = [SFExtensionMessageKey: response]
        context.completeRequest(returningItems: [responseItem], completionHandler: nil)
    }
}
