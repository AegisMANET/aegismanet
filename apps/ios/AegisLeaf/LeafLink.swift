// The BLE central: finds an AegisMANET node, opens the leaf service, and moves GATT
// fragments between CoreBluetooth and the shared core's LeafClient. Everything above
// fragments (hello, submit, fetch, retries) is in the core.

import CoreBluetooth
import Foundation

enum LeafUUID {
    // Must match am-host-iface::ble (provisional until the app ships).
    static let service = CBUUID(string: "da3f255c-5621-474c-a0c1-ca0a6b9f7b5f")
    static let rx = CBUUID(string: "da3f255d-5621-474c-a0c1-ca0a6b9f7b5f")
    static let tx = CBUUID(string: "da3f255e-5621-474c-a0c1-ca0a6b9f7b5f")
    static let info = CBUUID(string: "da3f255f-5621-474c-a0c1-ca0a6b9f7b5f")
}

final class LeafLink: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    private let client: LeafClient
    private let onStep: (Step) -> Void
    private let onStatus: (String) -> Void
    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var rx: CBCharacteristic?
    private var pending: [Data] = []
    private let queue = DispatchQueue(label: "aegis.leaf.ble")

    init(client: LeafClient, onStep: @escaping (Step) -> Void, onStatus: @escaping (String) -> Void) {
        self.client = client
        self.onStep = onStep
        self.onStatus = onStatus
        super.init()
        central = CBCentralManager(
            delegate: self, queue: queue,
            options: [CBCentralManagerOptionRestoreIdentifierKey: "aegis.leaf"])
    }

    /// Fragments the core produced outside a BLE callback (for example after compose).
    func apply(_ step: Step) {
        queue.async {
            self.pending.append(contentsOf: step.writes)
            self.pump()
            self.onStep(Step(writes: [], events: step.events))
        }
    }

    private func handle(_ step: Step) {
        pending.append(contentsOf: step.writes)
        pump()
        onStep(Step(writes: [], events: step.events))
    }

    /// Write queued fragments while CoreBluetooth has room (write without response).
    private func pump() {
        guard let p = peripheral, let rx = rx else { return }
        while !pending.isEmpty && p.canSendWriteWithoutResponse {
            p.writeValue(pending.removeFirst(), for: rx, type: .withoutResponse)
        }
    }

    private func scan() {
        guard central.state == .poweredOn, peripheral == nil else { return }
        onStatus("Looking for a node")
        central.scanForPeripherals(withServices: [LeafUUID.service], options: nil)
    }

    // MARK: central

    func centralManagerDidUpdateState(_ c: CBCentralManager) {
        switch c.state {
        case .poweredOn: scan()
        case .unauthorized: onStatus("Bluetooth not allowed: Settings > AegisMANET > Bluetooth")
        case .poweredOff: onStatus("Bluetooth is off")
        default: onStatus("Bluetooth unavailable")
        }
    }

    func centralManager(_ c: CBCentralManager, willRestoreState dict: [String: Any]) {}

    func centralManager(_ c: CBCentralManager, didDiscover p: CBPeripheral,
                        advertisementData: [String: Any], rssi: NSNumber) {
        // First node heard. Choosing by RSSI and the node's load beacon comes later.
        c.stopScan()
        peripheral = p
        p.delegate = self
        onStatus("Connecting to \(p.name ?? "a node")")
        c.connect(p, options: nil)
    }

    func centralManager(_ c: CBCentralManager, didConnect p: CBPeripheral) {
        p.discoverServices([LeafUUID.service])
    }

    func centralManager(_ c: CBCentralManager, didFailToConnect p: CBPeripheral, error: Error?) {
        drop()
    }

    func centralManager(_ c: CBCentralManager, didDisconnectPeripheral p: CBPeripheral,
                        error: Error?) {
        drop()
    }

    private func drop() {
        peripheral = nil
        rx = nil
        pending.removeAll()
        handle(client.disconnected())
        onStatus("Disconnected")
        scan()
    }

    // MARK: peripheral

    func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
        guard let s = p.services?.first(where: { $0.uuid == LeafUUID.service }) else {
            return central.cancelPeripheralConnection(p)
        }
        p.discoverCharacteristics([LeafUUID.rx, LeafUUID.tx], for: s)
    }

    func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error: Error?) {
        rx = s.characteristics?.first { $0.uuid == LeafUUID.rx }
        guard rx != nil, let tx = s.characteristics?.first(where: { $0.uuid == LeafUUID.tx }) else {
            return central.cancelPeripheralConnection(p)
        }
        p.setNotifyValue(true, for: tx)
    }

    func peripheral(_ p: CBPeripheral, didUpdateNotificationStateFor ch: CBCharacteristic,
                    error: Error?) {
        guard ch.uuid == LeafUUID.tx, ch.isNotifying, error == nil else {
            return central.cancelPeripheralConnection(p)
        }
        let mtu = UInt32(p.maximumWriteValueLength(for: .withoutResponse) + 3)
        onStatus("Connected to \(p.name ?? "a node")")
        handle(client.connected(attMtu: mtu))
    }

    func peripheral(_ p: CBPeripheral, didUpdateValueFor ch: CBCharacteristic, error: Error?) {
        guard ch.uuid == LeafUUID.tx, let v = ch.value else { return }
        handle(client.received(fragment: v))
    }

    func peripheralIsReady(toSendWriteWithoutResponse p: CBPeripheral) {
        pump()
    }
}
