// Spike UI: link status, compose, outbox, inbox, and creating a person identity.

import SwiftUI
import UIKit

@MainActor
final class Model: ObservableObject {
    @Published var status = "Starting"
    @Published var node: String?
    @Published var outbox: [OutboxEntry] = []
    @Published var inbox: [ClientEvent] = []
    @Published var address = UserDefaults.standard.string(forKey: "address")
    @Published var error: String?

    let client: LeafClient
    private var link: LeafLink!

    init() {
        let d = UserDefaults.standard
        let seq = UInt32(max(1, d.integer(forKey: "next-seq")))
        // A failure here means no Keychain or no randomness: nothing can work.
        let seed = try! Keys.nodeSeed()
        client = try! LeafClient(nodeSeed: seed, firstSeq: seq,
                                 senderName: d.string(forKey: "display-name"), coded: false)
        client.setCallsign(callsign: d.string(forKey: "callsign"))
        link = LeafLink(
            client: client,
            onStep: { [weak self] s in Task { @MainActor in self?.apply(s) } },
            onStatus: { [weak self] s in Task { @MainActor in self?.status = s } })
    }

    private func apply(_ s: Step) {
        for e in s.events {
            switch e {
            case .ready(let nodeId, _): node = nodeId
            case .closed: node = nil
            case .message: inbox.insert(e, at: 0)
            case .outbox: break
            }
        }
        outbox = client.outbox()
        UserDefaults.standard.set(Int(client.nextSeq()), forKey: "next-seq")
    }

    func send(_ text: String, to dest: LeafDestination, cls: LeafClass) {
        do {
            let ms = UInt64(Date().timeIntervalSince1970 * 1000)
            let s = try client.sendText(class: cls, destination: dest, body: text, nowMs: ms)
            UserDefaults.standard.set(Int(client.nextSeq()), forKey: "next-seq")
            link.apply(s)
            outbox = client.outbox()
        } catch {
            self.error = "\(error)"
        }
    }

    /// Labels this person's messages as an amateur's; blank takes it back.
    func setCallsign(_ call: String) {
        UserDefaults.standard.set(call, forKey: "callsign")
        client.setCallsign(callsign: call)
    }

    func createPerson(displayName: String) {
        do {
            let p = try AegisLeaf.createPerson(
                name: suggestHandleName(displayName: displayName),
                nowMinutes: UInt32(Date().timeIntervalSince1970 / 60))
            try Keys.store(Keys.root, p.rootSeed, userPresence: true)
            try Keys.store(Keys.device, p.deviceSeed)
            try Keys.store(Keys.archive, p.archiveSecret, userPresence: true)
            let d = UserDefaults.standard
            d.set(p.address, forKey: "address")
            d.set(displayName, forKey: "display-name")
            d.set(p.identityDoc, forKey: "identity-doc")
            d.set(p.deviceCert, forKey: "device-cert")
            address = p.address
        } catch {
            self.error = "\(error)"
        }
    }
}

@main
struct AegisLeafApp: App {
    @StateObject private var model = Model()
    var body: some Scene {
        WindowGroup { ContentView().environmentObject(model) }
    }
}

struct ContentView: View {
    @EnvironmentObject var m: Model
    @State private var text = ""
    @State private var target = ""
    @State private var kind = 0
    @State private var cls = LeafClass.chat
    @State private var name = ""
    @AppStorage("callsign") private var callsign = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Link") {
                    Text(m.status)
                    if let n = m.node { Text("Node \(n)").font(.caption.monospaced()) }
                    Text("This phone \(m.client.nodeId())").font(.caption.monospaced())
                }
                Section("Person") {
                    if let a = m.address {
                        // The whole address, number included: others may share the name.
                        Text(a).font(.body.monospaced()).textSelection(.enabled)
                        Button("Copy address") { UIPasteboard.general.string = a }
                        if let img = qrImage(a) {
                            Image(uiImage: img).interpolation(.none).resizable()
                                .frame(width: 200, height: 200)
                                .accessibilityLabel("QR code of your address")
                        }
                        Text("Show this code, or give the whole address, so people can write to you.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        TextField("Your name", text: $name)
                        Button("Create identity") { m.createPerson(displayName: name) }
                            .disabled(name.isEmpty)
                    }
                }
                Section("Amateur radio") {
                    TextField("Callsign", text: $callsign)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .onChange(of: callsign) { c in m.setCallsign(c) }
                    Text("Only if you hold an amateur licence. Amateur links can then carry your messages on any day.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Send") {
                    Picker("Class", selection: $cls) {
                        Text("Chat").tag(LeafClass.chat)
                        Text("Reunification").tag(LeafClass.reunification)
                        Text("SOS").tag(LeafClass.sos)
                    }
                    Picker("To", selection: $kind) {
                        Text("Node").tag(0); Text("Channel").tag(1); Text("Nearby").tag(2)
                    }.pickerStyle(.segmented)
                    if kind < 2 {
                        TextField(kind == 0 ? "Node id (32 hex digits)" : "Channel name",
                                  text: $target)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    TextField("Message", text: $text, axis: .vertical)
                    Button("Send") {
                        let d: LeafDestination = kind == 0 ? .node(id: target)
                            : kind == 1 ? .channel(name: target) : .neighbourhood(hops: 3)
                        m.send(text, to: d, cls: cls)
                        text = ""
                    }.disabled(text.isEmpty)
                    if let e = m.error { Text(e).foregroundStyle(.red) }
                }
                Section("Outbox") {
                    ForEach(m.outbox, id: \.mid) { e in
                        VStack(alignment: .leading) {
                            Text(e.body)
                            Text(describe(e.state)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                Section("Inbox") {
                    ForEach(Array(m.inbox.enumerated()), id: \.offset) { _, e in
                        if case let .message(_, from, sender, _, body, _) = e {
                            VStack(alignment: .leading) {
                                Text(body)
                                Text(sender ?? from).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("AegisMANET")
        }
    }

    private func describe(_ s: OutboxState) -> String {
        switch s {
        case .queued: return "Waiting for a node"
        case .sent: return "Sending"
        case .handedOff: return "With the node"
        case .inMesh: return "In the mesh"
        case .refused(let r): return "Not sent: \(r)"
        }
    }
}

/// The address as a QR code image, four white modules of margin around it.
func qrImage(_ text: String) -> UIImage? {
    guard let q = try? qrCode(text: text) else { return nil }
    let n = Int(q.size), side = n + 8
    let r = UIGraphicsImageRenderer(size: CGSize(width: side, height: side),
                                    format: { let f = UIGraphicsImageRendererFormat(); f.scale = 1; return f }())
    return r.image { ctx in
        UIColor.white.setFill(); ctx.fill(CGRect(x: 0, y: 0, width: side, height: side))
        UIColor.black.setFill()
        for y in 0..<n { for x in 0..<n where q.modules[y * n + x] == 1 {
            ctx.fill(CGRect(x: x + 4, y: y + 4, width: 1, height: 1))
        } }
    }
}
