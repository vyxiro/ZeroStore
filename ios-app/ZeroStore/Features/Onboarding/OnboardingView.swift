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

    var body: some View {
        NavigationStack {
            Form {
                Section("1. Loopback VPN Tunnel (On-Device)") {
                    HStack {
                        Label(
                            service.tunnelConnected ? "Loopback Active (10.7.0.1)" : "Loopback Disconnected",
                            systemImage: service.tunnelConnected ? "checkmark.shield.fill" : "shield.slash"
                        )
                        .foregroundStyle(service.tunnelConnected ? .green : .secondary)

                        Spacer()

                        Button(service.tunnelConnected ? "Disconnect" : "Connect") {
                            Task { await service.toggleLoopbackTunnel() }
                        }
                        .buttonStyle(.borderedProminent)
                    }

                    TextField("Loopback IP (10.7.0.1 / 127.0.0.1)", text: $service.loopbackIP)
                        .keyboardType(.numbersAndPunctuation)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    Text("Compatible with ZeroStore's built-in NEPacketTunnelProvider or LocalDevVPN routing without external servers.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("2. PC Workflow — Pairing File (iOS 16–26+)") {
                    if let summary = service.pairingSummary {
                        LabeledContent("File", value: service.pairingFileName ?? "Loaded")
                        LabeledContent("Format", value: summary.format == .mobileDevicePairing ? ".mobiledevicepairing" : ".rppairing")
                        if let udid = summary.udid {
                            LabeledContent("Device UDID", value: udid)
                        }
                        LabeledContent("Host ID", value: summary.hostId)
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
