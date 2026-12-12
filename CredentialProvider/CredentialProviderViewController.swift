import AppKit
import AuthenticationServices
import KeePassXCKit
import SwiftUI

/// AutoFill credential provider: lists KeePassXC entries for the requested site (passwords and one-time codes).
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = CredentialListModel()

    override func loadView() {
        model.onSelect = { [weak self] login in
            self?.select(login)
        }
        model.onCancel = { [weak self] in
            self?.cancel()
        }
        view = NSHostingView(rootView: CredentialListView(model: model))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        loadViewIfNeeded()
        fetchEntries(for: serviceIdentifiers, mode: .passwords)
    }

    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        loadViewIfNeeded()
        fetchEntries(for: serviceIdentifiers, mode: .oneTimeCodes)
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
    }

    private func fetchEntries(for serviceIdentifiers: [ASCredentialServiceIdentifier], mode: CredentialListModel.Mode) {
        model.mode = mode
        model.content = .loading

        guard let url = Self.siteURL(from: serviceIdentifiers) else {
            model.content = .message("Keine Website für diese Anmeldung erkannt.")
            return
        }

        Task { @MainActor in
            do {
                let group = try keychainAccessGroup()
                let result = try await runDetached { try lookupLogins(url: url, keychainGroup: group) }
                switch result {
                case .notConnected:
                    model.content = .message("Nicht verbunden – öffne die App „KeePassXC Safari“ und klicke auf „Mit KeePassXC verbinden“.")
                case .logins(let logins):
                    let entries = mode == .oneTimeCodes ? logins.filter(\.hasTOTP) : logins
                    model.content = entries.isEmpty
                        ? .message("Keine passenden Einträge gefunden.")
                        : .entries(entries)
                }
            } catch {
                model.content = .message(error.localizedDescription)
            }
        }
    }

    private func select(_ login: Login) {
        switch model.mode {
        case .passwords:
            let credential = ASPasswordCredential(user: login.login, password: login.password)
            extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
        case .oneTimeCodes:
            let uuid = login.uuid
            Task { @MainActor in
                do {
                    let group = try keychainAccessGroup()
                    let code = try await runDetached { try fetchTOTP(uuid: uuid, keychainGroup: group) }
                    extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
                } catch {
                    model.content = .message(error.localizedDescription)
                }
            }
        }
    }

    private func cancel() {
        extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
    }

    private static func siteURL(from serviceIdentifiers: [ASCredentialServiceIdentifier]) -> String? {
        guard let identifier = serviceIdentifiers.first else {
            return nil
        }
        switch identifier.type {
        case .URL:
            return identifier.identifier
        case .domain:
            return "https://" + identifier.identifier
        case .app:
            return nil
        @unknown default:
            return nil
        }
    }
}
