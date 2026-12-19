import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct P12ShareItem: Identifiable {
    let id = UUID()
    let url: URL
}

/// UIActivityViewController wrapper for handing the exported `.p12` to the
/// Files app / Share Sheet. The completion deletes the temporary file.
struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    var onComplete: () -> Void

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(
            activityItems: items,
            applicationActivities: nil
        )
        controller.completionWithItemsHandler = { _, _, _, _ in onComplete() }
        return controller
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

struct AuthView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @State private var appleID = ""
    @State private var password = ""
    @State private var savePassword = true
    @State private var twoFactorCode = ""
    @State private var useSMS = false
    @State private var p12Password = ""
    @State private var p12ShareItem: P12ShareItem?
    @State private var showP12Importer = false

    private let p12Types: [UTType] = [
        UTType(filenameExtension: "p12") ?? .data,
        UTType(filenameExtension: "pfx") ?? .data,
        .data
    ]

    var body: some View {
        NavigationStack {
            Form {
                if !service.savedAccounts.isEmpty {
                    Section("Saved Accounts") {
                        ForEach(service.savedAccounts, id: \.appleId) { account in
                            HStack {
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Circle()
                                            .fill(account.hasValidSession ? Color.green : Color.orange)
                                            .frame(width: 8, height: 8)
                                        Text(account.appleId)
                                            .font(.subheadline.weight(.semibold))
                                            .lineLimit(1)
                                    }
                                    Text(accountBadges(account))
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button(account.isActive ? "Active" : "Switch") {
                                    appleID = account.appleId
                                    if let savedPw = service.savedPassword(for: account.appleId) {
                                        password = savedPw
                                    } else {
                                        password = ""
                                    }
                                    Task { await service.switchAccount(appleID: account.appleId) }
                                }
                                .font(.caption.weight(.semibold))
                                .buttonStyle(.bordered)
                                .disabled(service.isBusy)
                            }
                            .swipeActions(edge: .trailing) {
                                Button("Remove", role: .destructive) {
                                    service.removeSavedAccount(appleID: account.appleId)
                                }
                            }
                        }
                    }
                }

                Section("Apple Account") {
                    TextField("Apple ID Email", text: $appleID)
                        .textContentType(.username)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    SecureField("Password", text: $password)
                        .textContentType(.password)

                    Toggle("Save password in iOS Keychain", isOn: $savePassword)
                        .font(.footnote)

                    HStack {
                        Button {
                            Task {
                                await service.signIn(
                                    appleID: appleID,
                                    password: password,
                                    savePassword: savePassword
                                )
                            }
                        } label: {
                            if service.isBusy {
                                ProgressView()
                            } else {
                                Text(service.isAuthenticated ? "Re-Authenticate" : "Sign In")
                            }
                        }
                        .buttonStyle(PrimaryMonoButtonStyle(compact: true))
                        .disabled(appleID.isEmpty || password.isEmpty || service.isBusy)

                        Spacer()

                        Button("Repair Login", role: .destructive) {
                            service.repairLoginSession()
                        }
                        .buttonStyle(.bordered)
                        .disabled(service.activeAppleID == nil)
                    }

                    if service.isAuthenticated, let active = service.activeAppleID {
                        Label("Signed in as \(active)", systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)

                        if !service.developerTeams.isEmpty {
                            Picker("Developer Team", selection: Binding(
                                get: { service.selectedTeamID ?? service.developerTeams.first?.teamId ?? "" },
                                set: { newTeam in
                                    Task { await service.selectDeveloperTeam(teamID: newTeam) }
                                }
                            )) {
                                ForEach(service.developerTeams, id: \.teamId) { team in
                                    Text("\(team.name) (\(team.isFreePersonal ? "Personal Free" : team.teamType))")
                                        .tag(team.teamId)
                                }
                            }
                        }
                    }
                }

                Section("Signing Certificate (.p12)") {
                    if let serial = service.cachedCertSerial {
                        LabeledContent("Active Cert Serial", value: serial)
                    } else {
                        Text("No cached signing certificate yet — install an app once and the 365-day cert is minted.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }

                    SecureField("Export / Import Password", text: $p12Password)

                    HStack {
                        Button {
                            Task {
                                if let url = await service.exportSigningCertificate(password: p12Password) {
                                    p12ShareItem = P12ShareItem(url: url)
                                }
                            }
                        } label: {
                            Label("Export .p12", systemImage: "key.fill")
                        }
                        .disabled(p12Password.isEmpty || service.cachedCertSerial == nil)

                        Button {
                            showP12Importer = true
                        } label: {
                            Label("Import .p12", systemImage: "square.and.arrow.down")
                        }
                        // Adopting another tool's cert works with an empty
                        // password too (PBES2/AES exports are often unencrypted).
                    }

                    Text("Export: save under On My iPhone for LiveContainer → Settings → JIT-less → Import Certificate. Import: adopt a cert another tool (AltStore/SideStore) already owns so refresh reuses it instead of revoking it.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Section("Dynamic Remote Client Config") {
                    TextField("Remote client-config.json URL", text: $service.remoteConfigURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)

                    Button("Refresh Remote Config & Node Health") {
                        Task { await service.bootstrapOnLaunch() }
                    }
                }

                Section("Anisette V3 Cluster (Windows ADI Priority)") {
                    ForEach(service.anisetteNodes, id: \.id) { node in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Image(systemName: node.healthy ? "circle.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(node.healthy ? .green : .orange)
                                    .font(.caption)
                                Text(node.name)
                                    .font(.headline)
                                Spacer()
                                Text(node.platform.uppercased())
                                    .font(.caption2.bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(node.platform.lowercased() == "windows" ? ZeroTheme.accentSoft : ZeroTheme.surface)
                                    .clipShape(Capsule())
                            }
                            Text(node.url)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if let ms = node.lastLatencyMs {
                                Text("Latency: \(ms) ms • Failures: \(node.consecutiveFailures)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            if let err = node.lastError {
                                Text(err)
                                    .font(.caption2)
                                    .foregroundStyle(.red)
                            }
                        }
                        .padding(.vertical, 2)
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
            .navigationTitle("Apple Account")
            .onAppear {
                service.refreshSavedAccounts()
                if appleID.isEmpty, let active = service.activeAppleID {
                    appleID = active
                    if let savedPw = service.savedPassword(for: active) {
                        password = savedPw
                    }
                }
                service.refreshCertSerial()
            }
            .onChange(of: service.p12ShareURL) { url in
                p12ShareItem = url.map(P12ShareItem.init)
            }
            .sheet(item: $p12ShareItem) { item in
                ShareSheet(items: [item.url]) {
                    service.cleanupExportedP12(item.url)
                }
            }
            .fileImporter(
                isPresented: $showP12Importer,
                allowedContentTypes: p12Types,
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let url = urls.first {
                    Task {
                        _ = await service.importSigningCertificate(
                            from: url,
                            password: p12Password
                        )
                    }
                }
            }
            .sheet(isPresented: $service.requiresTwoFactor) {
                NavigationStack {
                    Form {
                        Section("Two-Factor Authentication (\(service.twoFactorMethod))") {
                            TextField("6-Digit Verification Code", text: $twoFactorCode)
                                .keyboardType(.numberPad)
                            Toggle("Use SMS Code", isOn: $useSMS)
                            if useSMS && !service.trustedPhoneNumbers.isEmpty {
                                Picker("Trusted Phone", selection: Binding(
                                    get: { service.selectedPhoneID ?? service.trustedPhoneNumbers.first?.id ?? 1 },
                                    set: { service.selectedPhoneID = $0 }
                                )) {
                                    ForEach(service.trustedPhoneNumbers, id: \.id) { phone in
                                        Text("\(phone.numberWithDialCode)").tag(phone.id)
                                    }
                                }
                            }
                        }
                        Section {
                            Button("Verify Code") {
                                Task {
                                    await service.submitTwoFactor(
                                        code: twoFactorCode,
                                        isSMS: useSMS,
                                        phoneID: service.selectedPhoneID
                                    )
                                }
                            }
                            .disabled(twoFactorCode.count != 6 || service.isBusy)

                            Button("Send SMS Code Instead") {
                                useSMS = true
                                Task { await service.requestSMSCode(phoneID: service.selectedPhoneID) }
                            }
                        }
                    }
                    .navigationTitle("Apple 2FA")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { service.requiresTwoFactor = false }
                        }
                    }
                }
            }
        }
    }

    private func accountBadges(_ account: SavedAccountInfo) -> String {
        var parts: [String] = []
        parts.append(account.hasValidSession ? "Session Ready" : "Sign-In Needed")
        if account.hasCachedCert { parts.append("Cert") }
        if account.hasSavedPassword { parts.append("PW Saved") }
        return parts.joined(separator: " • ")
    }
}
