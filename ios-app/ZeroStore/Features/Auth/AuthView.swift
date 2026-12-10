import SwiftUI

struct AuthView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @State private var appleID = ""
    @State private var password = ""
    @State private var twoFactorCode = ""
    @State private var useSMS = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Apple ID (Zero-Lottery GrandSlam)") {
                    TextField("Apple ID Email", text: $appleID)
                        .textContentType(.username)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    SecureField("Password", text: $password)
                        .textContentType(.password)

                    HStack {
                        Button {
                            Task { await service.signIn(appleID: appleID, password: password) }
                        } label: {
                            if service.isBusy {
                                ProgressView()
                            } else {
                                Text(service.isAuthenticated ? "Re-Authenticate" : "Sign In")
                            }
                        }
                        .buttonStyle(.borderedProminent)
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
                                    .background(node.platform.lowercased() == "windows" ? Color.blue.opacity(0.18) : Color.gray.opacity(0.2))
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
                if appleID.isEmpty, let active = service.activeAppleID {
                    appleID = active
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
}
