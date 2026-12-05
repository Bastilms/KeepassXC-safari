import KeePassXCKit
import Observation
import SwiftUI

@MainActor
@Observable
final class CredentialListModel {
    enum Mode: Sendable {
        case passwords
        case oneTimeCodes
    }

    enum Content {
        case loading
        case message(String)
        case entries([Login])
    }

    var mode: Mode = .passwords
    var content: Content = .loading
    var onSelect: ((Login) -> Void)?
    var onCancel: (() -> Void)?
}

struct CredentialListView: View {
    let model: CredentialListModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(model.mode == .passwords ? "Passwort auswählen" : "Einmalcode auswählen")
                .font(.headline)

            content
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

            HStack {
                Spacer()
                Button("Abbrechen") {
                    model.onCancel?()
                }
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(16)
        .frame(minWidth: 420, minHeight: 320)
    }

    @ViewBuilder
    private var content: some View {
        switch model.content {
        case .loading:
            ProgressView("Einträge werden geladen …")
        case .message(let text):
            Text(text)
                .foregroundStyle(.secondary)
        case .entries(let logins):
            List(logins, id: \.uuid) { login in
                Button {
                    model.onSelect?(login)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(login.name.isEmpty ? login.login : login.name)
                        Text(login.login)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
    }
}
