import SwiftUI
import UniformTypeIdentifiers

struct SignerView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @Binding var preselectedIPA: URL?

    @State private var selectedIPA: URL?
    @State private var customBundleID = ""
    @State private var customDisplayName = ""
    @State private var tweakURLs: [URL] = []

    @State private var showIPAPicker = false
    @State private var showTweakPicker = false

    private let ipaTypes: [UTType] = [
        UTType(filenameExtension: "ipa") ?? .data,
        .archive,
        .data
    ]

    private let tweakTypes: [UTType] = [
        UTType(filenameExtension: "dylib") ?? .data,
        UTType(filenameExtension: "deb") ?? .data,
        .data
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section("IPA Package") {
                    if let ipa = selectedIPA {
                        LabeledContent("Selected IPA", value: ipa.lastPathComponent)
                    } else {
                        Text("Pick an .ipa file from Files or share one directly into ZeroStore.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }

                    Button("Choose .ipa File") {
                        showIPAPicker = true
                    }
                }

                Section("Customization (Optional)") {
                    TextField("Custom Bundle ID (avoids collisions)", text: $customBundleID)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Custom Display Name", text: $customDisplayName)
                }

                Section("Tweak Injection (.dylib / .deb)") {
                    if tweakURLs.isEmpty {
                        Text("No tweaks attached")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(tweakURLs, id: \.self) { url in
                            Label(url.lastPathComponent, systemImage: "puzzlepiece.extension")
                        }
                        .onDelete { offsets in
                            tweakURLs.remove(atOffsets: offsets)
                        }
                    }

                    Button("Add .dylib or .deb Tweak") {
                        showTweakPicker = true
                    }
                }

                Section {
                    Button {
                        guard let ipa = selectedIPA else { return }
                        Task {
                            await service.signAndInstallIPA(
                                ipaURL: ipa,
                                customBundleID: customBundleID.isEmpty ? nil : customBundleID,
                                customDisplayName: customDisplayName.isEmpty ? nil : customDisplayName,
                                tweakURLs: tweakURLs
                            )
                        }
                    } label: {
                        if service.isBusy {
                            HStack {
                                ProgressView()
                                Text(service.progressStage)
                            }
                        } else {
                            Label("Sign & Install via Loopback", systemImage: "hammer.fill")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(selectedIPA == nil || service.isBusy || !service.isAuthenticated)
                }

                if service.isBusy && service.progressPercent > 0 {
                    Section("Progress") {
                        ProgressView(value: service.progressPercent) {
                            Text("\(Int(service.progressPercent * 100))% — \(service.progressStage)")
                        }
                    }
                }

                if let msg = service.statusMessage {
                    Section("Status") {
                        Text(msg).foregroundStyle(.green)
                    }
                }
                if let err = service.errorMessage {
                    Section("Error") {
                        Text(err).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("IPA Signer")
            .onChange(of: preselectedIPA) { newValue in
                if let newValue {
                    selectedIPA = newValue
                }
            }
            .fileImporter(
                isPresented: $showIPAPicker,
                allowedContentTypes: ipaTypes,
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let first = urls.first {
                    selectedIPA = first
                }
            }
            .fileImporter(
                isPresented: $showTweakPicker,
                allowedContentTypes: tweakTypes,
                allowsMultipleSelection: true
            ) { result in
                if case .success(let urls) = result {
                    tweakURLs.append(contentsOf: urls)
                }
            }
        }
    }
}
