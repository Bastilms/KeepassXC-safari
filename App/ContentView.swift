import SwiftUI

struct ContentView: View {
    @State private var model = AppModel()

    var body: some View {
        Form {
            Section("Safari-Erweiterung") {
                LabeledContent("Status", value: model.extensionStatus)
                Button("Safari-Einstellungen öffnen") {
                    model.openSafariPreferences()
                }
            }

            Section("AutoFill (Passwörter & Einmalcodes)") {
                LabeledContent("Gespeicherte Verbindungen", value: "\(model.associationCount)")
                Button("Mit KeePassXC verbinden") {
                    model.connect()
                }
                .disabled(model.isBusy)
                Button("Verbindung prüfen") {
                    model.checkConnections()
                }
                .disabled(model.isBusy)
                Button("AutoFill-Einstellungen öffnen") {
                    model.openAutoFillSettings()
                }
                if !model.statusMessage.isEmpty {
                    Text(model.statusMessage)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 480, minHeight: 380)
        .task {
            model.refresh()
        }
    }
}
