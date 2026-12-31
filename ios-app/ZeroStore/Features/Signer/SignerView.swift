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
    /// second silently wins). Keep `showFileImporter` separate from
    /// `lastPickerMode` because SwiftUI resets `isPresented` to `false` BEFORE
    /// invoking the completion closure on iOS 17–26 — clearing an optional mode
    /// in the binding setter drops every picked file silently.
    private enum FilePickerMode: Equatable { case ipa, tweaks }

    @State private var showFileImporter = false
    @State private var lastPickerMode: FilePickerMode = .ipa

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
                                        lastPickerMode = .tweaks
                                        showFileImporter = true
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
                        if service.isInstallingIPA {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text("Signing & Installing…")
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
                    .disabled(selectedIPA == nil || service.isInstallingIPA || !service.isAuthenticated)

                    if service.isInstallingIPA {
                        InstallProgressCard(
                            progress: service.progressPercent,
                            stage: service.progressStage
                        )
                        .transition(.asymmetric(
                            insertion: .scale(scale: 0.94).combined(with: .opacity),
                            removal: .opacity
                        ))
                    } else if let installedName = service.signerCompletedAppName {
                        InstallSuccessCard(appName: installedName)
                            .transition(.scale(scale: 0.92).combined(with: .opacity))
                    }

                    if !service.isAuthenticated {
                        Text("Sign in with your Apple ID in Account before signing apps.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    if !service.hasAnyPairingRecord {
                        Text("Import a .mobiledevicepairing or .rppairing file in Setup before installing.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    if let msg = service.signerStatusMessage, service.signerCompletedAppName == nil {
                        Text(msg).font(.footnote).foregroundStyle(.green)
                    }
                    if let err = service.signerErrorMessage {
                        Text(err).font(.footnote).foregroundStyle(.red)
                    }
                }
                .padding()
                .animation(.spring(response: 0.4, dampingFraction: 0.8), value: service.isInstallingIPA)
                .animation(.spring(response: 0.4, dampingFraction: 0.78), value: service.signerCompletedAppName)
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
                isPresented: $showFileImporter,
                allowedContentTypes: lastPickerMode == .tweaks ? tweakTypes : ipaTypes,
                allowsMultipleSelection: lastPickerMode == .tweaks
            ) { result in
                let mode = lastPickerMode
                switch result {
                case .success(let urls):
                    switch mode {
                    case .tweaks:
                        tweakURLs.append(contentsOf: urls.compactMap { stageImmediately($0, isIPA: false) })
                    case .ipa:
                        if let first = urls.first {
                            service.signerCompletedAppName = nil
                            selectedIPA = stageImmediately(first, isIPA: true)
                        }
                    }
                case .failure(let error):
                    service.signerErrorMessage = "File picker failed: \(error.localizedDescription)"
                }
            }
        }
    }

    /// `SourcesView` hands the Signer a URL through a tab binding. A lazily
    /// created tab would miss a plain `onChange`, so consume it on appear too.
    private func consumePreselectedIPA() {
        guard let url = preselectedIPA else { return }
        service.signerCompletedAppName = nil
        selectedIPA = stageImmediately(url, isIPA: true)
        customBundleID = ""
        customDisplayName = ""
        tweakURLs = []
        preselectedIPA = nil
    }

    /// Copy security-scoped picks into the sandbox while the picker's access
    /// grant is still live. IPAs are also materialized from iCloud and checked
    /// for a real ZIP header before they can reach the signing path.
    private func stageImmediately(_ source: URL, isIPA: Bool) -> URL? {
        if isIPA || source.pathExtension.lowercased() == "ipa" {
            do {
                service.signerErrorMessage = nil
                service.signerStatusMessage = nil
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
        do {
            try FileManager.default.copyItem(at: source, to: dest)
            return dest
        } catch {
            service.signerErrorMessage = "Could not import \(source.lastPathComponent): \(error.localizedDescription)"
            return nil
        }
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
                    service.signerCompletedAppName = nil
                    lastPickerMode = .ipa
                    showFileImporter = true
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
                    lastPickerMode = .ipa
                    showFileImporter = true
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

/// Glowing circular progress gauge + animated 4-step pipeline tracker for IPA installation.
private struct InstallProgressCard: View {
    let progress: Double
    let stage: String

    @State private var orbitAngle: Double = 0
    @State private var pulse = false

    private let steps: [(label: String, icon: String, threshold: Double)] = [
        ("Inspect", "doc.zipper", 0.0),
        ("Provision", "key.fill", 0.25),
        ("Sign", "checkmark.seal.fill", 0.44),
        ("Install", "iphone.and.arrow.forward", 0.59)
    ]

    private var activeIndex: Int {
        var idx = 0
        for (i, step) in steps.enumerated() where progress >= step.threshold {
            idx = i
        }
        return idx
    }

    var body: some View {
        VStack(spacing: 18) {
            ZStack {
                Circle()
                    .stroke(Color.white.opacity(pulse ? 0.16 : 0.05), lineWidth: 12)
                    .frame(width: 96, height: 96)
                    .scaleEffect(pulse ? 1.08 : 0.96)

                Circle()
                    .stroke(Color.white.opacity(0.10), lineWidth: 7)
                    .frame(width: 86, height: 86)

                Circle()
                    .trim(from: 0, to: max(0.04, min(1.0, progress)))
                    .stroke(
                        AngularGradient(
                            colors: [.cyan, .mint, .green, .white, .cyan],
                            center: .center
                        ),
                        style: StrokeStyle(lineWidth: 7, lineCap: .round)
                    )
                    .frame(width: 86, height: 86)
                    .rotationEffect(.degrees(-90))
                    .animation(.easeOut(duration: 0.3), value: progress)

                Circle()
                    .trim(from: 0, to: 0.14)
                    .stroke(Color.white.opacity(0.8), style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                    .frame(width: 98, height: 98)
                    .rotationEffect(.degrees(orbitAngle))

                VStack(spacing: 2) {
                    Text("\(Int(progress * 100))%")
                        .font(.system(size: 20, weight: .bold, design: .rounded))
                    Text(steps[activeIndex].label)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
            }

            Text(stage.isEmpty ? "Preparing installation…" : stage)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .lineLimit(2)

            // 4-step pipeline tracker
            HStack(spacing: 0) {
                ForEach(Array(steps.enumerated()), id: \.offset) { idx, step in
                    VStack(spacing: 6) {
                        ZStack {
                            Circle()
                                .fill(stepBackground(idx))
                                .frame(width: 30, height: 30)
                            if idx < activeIndex {
                                Image(systemName: "checkmark")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(.black)
                            } else {
                                Image(systemName: step.icon)
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(idx == activeIndex ? .white : .secondary)
                            }
                        }
                        .scaleEffect(idx == activeIndex && pulse ? 1.12 : 1.0)
                        Text(step.label)
                            .font(.caption2.weight(idx <= activeIndex ? .semibold : .regular))
                            .foregroundStyle(idx <= activeIndex ? .primary : .secondary)
                    }
                    .frame(maxWidth: .infinity)

                    if idx < steps.count - 1 {
                        Rectangle()
                            .fill(idx < activeIndex ? Color.green : Color.white.opacity(0.14))
                            .frame(height: 2)
                            .offset(y: -9)
                            .frame(maxWidth: 24)
                    }
                }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity)
        .background(
            LinearGradient(
                colors: [Color.white.opacity(0.08), Color.white.opacity(0.03)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .stroke(
                    LinearGradient(
                        colors: [Color.cyan.opacity(0.4), Color.green.opacity(0.3), Color.white.opacity(0.08)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1
                )
        )
        .onAppear {
            withAnimation(.linear(duration: 1.5).repeatForever(autoreverses: false)) {
                orbitAngle = 360
            }
            withAnimation(.easeInOut(duration: 0.95).repeatForever(autoreverses: true)) {
                pulse = true
            }
        }
    }

    private func stepBackground(_ idx: Int) -> Color {
        if idx < activeIndex { return .green }
        if idx == activeIndex { return Color.cyan.opacity(0.35) }
        return Color.white.opacity(0.08)
    }
}

private struct InstallSuccessCard: View {
    let appName: String
    @State private var popped = false

    var body: some View {
        HStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(Color.green.opacity(0.22))
                    .frame(width: 46, height: 46)
                    .scaleEffect(popped ? 1.0 : 0.4)
                Image(systemName: "checkmark.seal.fill")
                    .font(.title2)
                    .foregroundStyle(.green)
                    .scaleEffect(popped ? 1.0 : 0.2)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text("Installed \(appName)")
                    .font(.headline)
                    .foregroundStyle(.primary)
                Text("Ready on your Home Screen • Auto-refresh cached")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(16)
        .background(Color.green.opacity(0.10))
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(Color.green.opacity(0.35), lineWidth: 1)
        )
        .onAppear {
            withAnimation(.spring(response: 0.45, dampingFraction: 0.58)) {
                popped = true
            }
        }
    }
}
