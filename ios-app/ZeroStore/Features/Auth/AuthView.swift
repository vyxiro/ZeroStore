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
    @State private var showPassword = false
    @State private var savePassword = true
    @State private var twoFactorCode = ""
    @State private var useSMS = false
    @State private var p12Password = ""
    @State private var p12ShareItem: P12ShareItem?
    private enum AuthPickerMode: Equatable { case p12, bundle }
    @State private var showFileImporter = false
    @State private var lastPickerMode: AuthPickerMode = .p12

    private let p12Types: [UTType] = [
        UTType(filenameExtension: "p12") ?? .data,
        UTType(filenameExtension: "pfx") ?? .data,
        .data
    ]

    private let bundleTypes: [UTType] = [
        UTType(filenameExtension: "zsbundle") ?? .json,
        .json,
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
                    if service.isAuthenticated, let active = service.activeAppleID, service.sessionLocked {
                        Label("Signed in as \(active)", systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)

                        Label("Session Locked — no phone login needed while active.", systemImage: "lock.fill")
                            .font(.caption)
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

                        Button {
                            service.sessionLocked = false
                        } label: {
                            Label("Unlock Re-Authenticate / Repair", systemImage: "lock.open")
                        }
                        .font(.footnote.weight(.semibold))
                        .buttonStyle(.bordered)
                    } else {
                        TextField("Apple ID Email", text: $appleID)
                            .textContentType(.username)
                            .keyboardType(.emailAddress)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()

                        HStack {
                            if showPassword {
                                TextField("Password", text: $password)
                                    .textContentType(.password)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            } else {
                                SecureField("Password", text: $password)
                                    .textContentType(.password)
                            }
                            Button {
                                showPassword.toggle()
                            } label: {
                                Image(systemName: showPassword ? "eye.slash.fill" : "eye.fill")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(showPassword ? "Hide password" : "Show password")
                        }

                        Toggle("Save password in iOS Keychain", isOn: $savePassword)
                            .font(.footnote)

                        HStack {
                            Button {
                                Task {
                                    await service.signIn(
                                        appleID: appleID.trimmingCharacters(in: .whitespacesAndNewlines),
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
                            .disabled(appleID.isEmpty || password.isEmpty || service.isBusy || service.antiLockRemainingSeconds > 0)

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

                            Button {
                                service.sessionLocked = true
                            } label: {
                                Label("Lock Session", systemImage: "lock.fill")
                            }
                            .font(.caption.weight(.semibold))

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

                    Button {
                        lastPickerMode = .bundle
                        showFileImporter = true
                    } label: {
                        Label("Import ZeroLoader Session (.zsbundle)", systemImage: "square.and.arrow.down.on.square")
                    }
                    .font(.footnote.weight(.semibold))

                    if let until = service.antiLockUntil, until > Date() {
                        Label("Anti-Lock Shield active — wait until \(until.formatted(date: .omitted, time: .standard)) before signing in again.", systemImage: "shield.lefthalf.filled")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    Text("Anti-Lock tip: use a dedicated secondary Apple ID for sideloading and keep Session Locked ON once signed in.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                Section("Signing Certificate (.p12)") {
                    if let active = service.activeAppleID {
                        Text("For \(active) — switch accounts above to manage another email's certificate.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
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
                            lastPickerMode = .p12
                            showFileImporter = true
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

                Section("Anisette V3 Cluster (Sticky ADI)") {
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
                        if err.contains("-20970") || err.localizedCaseInsensitiveContains("locked") {
                            Text("Tip: Do not tap Sign In repeatedly. Confirm your primary Apple ID email and check account.apple.com first.")
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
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
                isPresented: $showFileImporter,
                allowedContentTypes: lastPickerMode == .bundle ? bundleTypes : p12Types,
                allowsMultipleSelection: false
            ) { result in
                let mode = lastPickerMode
                if case .success(let urls) = result, let url = urls.first {
                    switch mode {
                    case .p12:
                        Task {
                            _ = await service.importSigningCertificate(
                                from: url,
                                password: p12Password
                            )
                        }
                    case .bundle:
                        if service.importSessionBundleFile(from: url) {
                            Task { await service.refreshDeveloperTeams() }
                        }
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
        if account.hasCachedCert {
            if let serial = account.certSerial, !serial.isEmpty {
                parts.append("Cert \(serial)")
            } else {
                parts.append("Cert")
            }
            if account.allowCertRotation {
                parts.append("Rotation Unlocked")
            }
        } else {
            parts.append("No Cert Yet")
        }
        if account.hasSavedPassword { parts.append("PW Saved") }
        return parts.joined(separator: " • ")
    }
}
