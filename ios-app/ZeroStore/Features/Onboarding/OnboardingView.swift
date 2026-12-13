import SwiftUI
import UniformTypeIdentifiers

struct OnboardingView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @State private var showPairingImporter = false
    @State private var wirelessPin = ""
    @State private var wirelessHost = "127.0.0.1"
    @State private var wirelessPort = "49152"

    private let pairingTypes: [UTType] = [
        UTType(filenameExtension: "mobiledevicepairing") ?? .data,
        UTType(filenameExtension: "rppairing") ?? .data,
        .propertyList,
        .xml,
        .data
    ]

    private var statusIcon: String {
        switch service.loopbackStatus {
        case .reachable: return "checkmark.shield.fill"
        case .checking: return "arrow.triangle.2.circlepath"
        case .unknown: return "shield"
        case .unreachable: return "shield.slash"
        }
    }

    private var statusColor: Color {
        switch service.loopbackStatus {
        case .reachable: return .green
        case .checking: return .secondary
        case .unknown: return .secondary
        case .unreachable: return .orange
        }
    }

    private func probeRow(_ title: String, ok: Bool) -> some View {
        HStack(spacing: 8) {
            Image(systemName: ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(ok ? Color.green : Color.orange)
            Text(title)
                .font(.footnote)
            Spacer()
            Text(ok ? "OK" : "Failed")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("1. Loopback VPN") {
                    Picker("Mode", selection: Binding(
                        get: { service.loopbackMode },
                        set: { mode in Task { await service.setLoopbackMode(mode) } }
                    )) {
                        ForEach(LoopbackMode.availableCases) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)

                    HStack {
                        Label(service.loopbackStatus.label, systemImage: statusIcon)
                            .foregroundStyle(statusColor)

                        Spacer()

                        if service.loopbackMode == .external {
                            Button("Check Connection") {
                                Task { await service.refreshTunnelStatus(forceProbe: true) }
                            }
                            .buttonStyle(.bordered)
                            .disabled(service.loopbackStatus == .checking)
                        } else {
                            Button(service.tunnelConnected ? "Disconnect" : "Connect") {
                                Task { await service.toggleLoopbackTunnel() }
                            }
                            .buttonStyle(PrimaryMonoButtonStyle(compact: true))
                        }
                    }

                    TextField("Loopback IP (10.7.0.1 / 127.0.0.1)", text: $service.loopbackIP)
                        .keyboardType(.numbersAndPunctuation)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    Text(service.loopbackMode.detail)
                        .font(.footnote)
                        .foregroundStyle(.secondary)

                    if let hint = service.loopbackHint {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(hint)
                                .font(.footnote)
                                .foregroundStyle(.orange)
                        }
                    }
                }

                Section("2. PC Workflow — Pairing File (iOS 16–26+)") {
                    if let summary = service.pairingSummary {
                        LabeledContent("File", value: service.pairingFileName ?? "Loaded")
                        LabeledContent("Format", value: summary.format == .mobileDevicePairing ? ".mobiledevicepairing" : ".rppairing")
                        if let udid = summary.udid {
                            LabeledContent("Device UDID", value: udid)
                        }
                        LabeledContent("Host ID", value: summary.hostId)
                        LabeledContent("Install/Refresh Ready", value: service.pairingVerdict)
                        if service.lockdownPairingBytes == nil {
                            Text(".rppairing only covers wireless pairing. Install and 7-day refresh need the USB record that ZeroLoader exports (Export Pairing → .mobiledevicepairing).")
                                .font(.footnote)
                                .foregroundStyle(.orange)
                        } else if service.isProbingPairing {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text("Testing pairing record…")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        } else if let probe = service.pairingProbe {
                            VStack(alignment: .leading, spacing: 6) {
                                probeRow("VPN route", ok: probe.transportOk)
                                probeRow("lockdownd", ok: probe.lockdowndOk)
                                probeRow("TLS session", ok: probe.sessionOk)
                                probeRow("Device UDID", ok: probe.udidMatches)
                            }
                            Text(probe.message)
                                .font(.footnote)
                                .foregroundStyle(
                                    probe.sessionOk && probe.udidMatches ? Color.green : Color.orange
                                )
                        }
                    } else {
                        Text("No pairing record imported yet. iLoader / Impactor / Sideloadly can inject pairing files directly into Documents/, or import manually below.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }

                    HStack {
                        Button("Import Pairing File") {
                            showPairingImporter = true
                        }
                        .buttonStyle(.bordered)

                        Button("Rescan Documents") {
                            service.scanDocumentsForPairingFiles()
                        }
                        .buttonStyle(.bordered)
                    }

                    if service.lockdownPairingBytes != nil {
                        Button {
                            Task { await service.runPairingProbe() }
                        } label: {
                            if service.isProbingPairing {
                                ProgressView()
                            } else {
                                Label("Test Pairing", systemImage: "checkmark.shield")
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(service.isProbingPairing)
                    }
                }

                Section("3. Non-PC Workflow — iOS 27+ Wireless Pairing") {
                    TextField("6-Digit Wireless Debugging PIN", text: $wirelessPin)
                        .keyboardType(.numberPad)
                    HStack {
                        TextField("Host IP", text: $wirelessHost)
                            .keyboardType(.numbersAndPunctuation)
                        TextField("Port", text: $wirelessPort)
                            .keyboardType(.numberPad)
                            .frame(width: 90)
                    }

                    Button {
                        let portNum = UInt16(wirelessPort) ?? 49152
                        Task {
                            await service.pairWirelesslyIOS27(
                                pin: wirelessPin,
                                hostIP: wirelessHost,
                                port: portNum
                            )
                        }
                    } label: {
                        if service.isBusy {
                            ProgressView()
                        } else {
                            Label("Pair Wirelessly (iOS 27+)", systemImage: "wifi.circle.fill")
                        }
                    }
                    .disabled(wirelessPin.count != 6 || service.isBusy)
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
            .navigationTitle("Device Setup")
            .task {
                await service.probePairingIfUntested()
            }
            .fileImporter(
                isPresented: $showPairingImporter,
                allowedContentTypes: pairingTypes,
                allowsMultipleSelection: false
            ) { result in
                if case .success(let urls) = result, let first = urls.first {
                    do {
                        try service.importPairingFile(url: first)
                    } catch {
                        service.errorMessage = error.localizedDescription
                    }
                }
            }
        }
    }
}
