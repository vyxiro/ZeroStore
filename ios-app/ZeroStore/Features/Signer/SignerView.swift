import SwiftUI
import UniformTypeIdentifiers

struct SignerView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @Binding var preselectedIPA: URL?

    @State private var selectedIPA: URL?
    @State private var customBundleID = ""
    @State private var customDisplayName = ""
    @State private var tweakURLs: [URL] = []
    @State private var showAdvanced = false

    /// One importer at a time, driven by the button that opened it. Two
    /// `.fileImporter` modifiers on the same view conflict in SwiftUI (the
    /// second silently wins), which is why "Browse .ipa File" looked dead.
    private enum FilePickerMode: Equatable { case ipa, tweaks }

    @State private var pickerMode: FilePickerMode?

    /// `.item` keeps every file selectable in Files (strict custom UTIs grey out
    /// `.ipa`); IPAStaging then validates the extension + ZIP header, and iCloud
    /// placeholders are materialized before signing.
    private let ipaTypes: [UTType] = [.item]

    private let tweakTypes: [UTType] = [
        UTType(filenameExtension: "dylib") ?? .data,
        UTType(filenameExtension: "deb") ?? .data,
        .data
    ]

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    ipaPickerCard

                    DisclosureGroup("Optional: Bundle ID, Name & Tweaks", isExpanded: $showAdvanced) {
                        VStack(alignment: .leading, spacing: 12) {
                            TextField("Custom Bundle ID (optional)", text: $customBundleID)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .padding(12)
                                .background(Color.white.opacity(0.06))
                                .clipShape(RoundedRectangle(cornerRadius: 12))

                            TextField("Custom App Name (optional)", text: $customDisplayName)
                                .padding(12)
                                .background(Color.white.opacity(0.06))
                                .clipShape(RoundedRectangle(cornerRadius: 12))

                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text("Tweaks (.dylib / .deb)")
                                        .font(.subheadline.weight(.semibold))
                                    Spacer()
                                    Button("+ Add Tweak") {
                                        pickerMode = .tweaks
                                    }
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(ZeroTheme.accent)
                                }

                                if tweakURLs.isEmpty {
                                    Text("None attached")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                } else {
                                    ForEach(tweakURLs, id: \.self) { url in
                                        HStack {
                                            Label(url.lastPathComponent, systemImage: "puzzlepiece.extension")
                                                .font(.caption)
                                            Spacer()
                                            Button {
                                                tweakURLs.removeAll { $0 == url }
                                            } label: {
                                                Image(systemName: "xmark.circle.fill")
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                        .padding(8)
                                        .background(Color.white.opacity(0.05))
                                        .clipShape(RoundedRectangle(cornerRadius: 10))
                                    }
                                }
                            }
                        }
                        .padding(.top, 10)
                    }
                    .padding(14)
                    .background(Color.white.opacity(0.05))
                    .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))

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
                            HStack(spacing: 8) {
                                ProgressView()
                                Text(service.progressStage)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                        } else {
                            Label("Sign & Install App", systemImage: "hammer.fill")
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 6)
                        }
                    }
                    .buttonStyle(PrimaryMonoButtonStyle())
                    
                    .disabled(selectedIPA == nil || service.isBusy || !service.isAuthenticated)

                    if !service.isAuthenticated {
                        Text("Sign in with your Apple ID in Account before signing apps.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    if service.lockdownPairingBytes == nil {
                        Text(
                            service.pairingSummary?.format == .remotePairing
                                ? "Your pairing file is a RemotePairing (.rppairing) record. Installing and 7-day refresh also need the USB .mobiledevicepairing file — import it in Setup."
                                : "Import a .mobiledevicepairing file in Setup before installing."
                        )
                        .font(.caption)
                        .foregroundStyle(.orange)
                    }

                    if service.isBusy && service.progressPercent > 0 {
                        ProgressView(value: service.progressPercent) {
                            Text("\(Int(service.progressPercent * 100))% — \(service.progressStage)")
                                .font(.caption)
                        }
                        .tint(ZeroTheme.accent)
                    }

                    if let msg = service.signerStatusMessage {
                        Text(msg).font(.footnote).foregroundStyle(.green)
                    }
                    if let err = service.signerErrorMessage {
                        Text(err).font(.footnote).foregroundStyle(.red)
                    }
                }
                .padding()
            }
            .background(ZeroTheme.background)
            .navigationTitle("Quick Sign")
            .onAppear {
                consumePreselectedIPA()
            }
            .onChange(of: preselectedIPA) { _ in
                consumePreselectedIPA()
            }
            .fileImporter(
                isPresented: Binding(
                    get: { pickerMode != nil },
                    set: { presented in if !presented { pickerMode = nil } }
                ),
                allowedContentTypes: pickerMode == .tweaks ? tweakTypes : ipaTypes,
                allowsMultipleSelection: pickerMode == .tweaks
            ) { result in
                let mode = pickerMode
                pickerMode = nil
                switch (mode, result) {
                case (.some(.tweaks), .success(let urls)):
                    tweakURLs.append(contentsOf: urls.compactMap { stageImmediately($0) })
                case (.some(.ipa), .success(let urls)):
                    if let first = urls.first {
                        selectedIPA = stageImmediately(first)
                    }
                default:
                    break
                }
            }
        }
    }

    /// `SourcesView` hands the Signer a URL through a tab binding. A lazily
    /// created tab would miss a plain `onChange`, so consume it on appear too.
    private func consumePreselectedIPA() {
        guard let url = preselectedIPA else { return }
        selectedIPA = stageImmediately(url)
        customBundleID = ""
        customDisplayName = ""
        tweakURLs = []
        preselectedIPA = nil
    }

    /// Copy security-scoped picks into the sandbox while the picker's access
    /// grant is still live. IPAs are also materialized from iCloud and checked
    /// for a real ZIP header before they can reach the signing path.
    private func stageImmediately(_ source: URL) -> URL? {
        if source.pathExtension.lowercased() == "ipa" {
            do {
                service.signerErrorMessage = nil
                return try IPAStaging.stageIPA(at: source)
            } catch {
                service.signerErrorMessage = error.localizedDescription
                return nil
            }
        }

        let accessed = source.startAccessingSecurityScopedResource()
        defer { if accessed { source.stopAccessingSecurityScopedResource() } }
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("zerostore_staging", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let dest = dir.appendingPathComponent("\(UUID().uuidString)-\(source.lastPathComponent)")
        try? FileManager.default.removeItem(at: dest)
        if (try? FileManager.default.copyItem(at: source, to: dest)) != nil {
            return dest
        }
        return source
    }

    private var ipaPickerCard: some View {
        VStack(spacing: 12) {
            Image(systemName: selectedIPA == nil ? "arrow.up.doc.fill" : "checkmark.seal.fill")
                .font(.system(size: 34))
                .foregroundStyle(ZeroTheme.accent)

            if let ipa = selectedIPA {
                Text(ipa.lastPathComponent)
                    .font(.headline)
                    .lineLimit(1)
                Button("Choose Different .ipa") {
                    pickerMode = .ipa
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(ZeroTheme.accent)
            } else {
                Text("Select any .ipa to sign & install")
                    .font(.headline)
                Text("Or pick an app from the Store tab with 1 tap.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("Browse .ipa File") {
                    pickerMode = .ipa
                }
                .buttonStyle(PrimaryMonoButtonStyle())
                
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 26)
        .padding(.horizontal, 16)
        .background(Color.white.opacity(0.05))
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .strokeBorder(style: StrokeStyle(lineWidth: 1.5, dash: [6]))
                .foregroundStyle(ZeroTheme.stroke)
        )
    }
}
