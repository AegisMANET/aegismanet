// The BLE central: finds an AegisMANET node, opens the leaf service, and moves GATT
// fragments between Android's Bluetooth stack and the shared core's LeafClient.
// Everything above fragments (hello, submit, fetch, retries) is in the core.

package org.aegismanet.leaf

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import uniffi.am_phone.LeafClient
import uniffi.am_phone.Step
import java.util.ArrayDeque
import java.util.UUID

object LeafUuid {
    // Must match am-host-iface::ble (provisional until the app ships).
    val SERVICE: UUID = UUID.fromString("da3f255c-5621-474c-a0c1-ca0a6b9f7b5f")
    val RX: UUID = UUID.fromString("da3f255d-5621-474c-a0c1-ca0a6b9f7b5f")
    val TX: UUID = UUID.fromString("da3f255e-5621-474c-a0c1-ca0a6b9f7b5f")
    val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
}

/** Asks for a large ATT MTU; Android grants up to 517. */
private const val WANT_MTU = 247

@SuppressLint("MissingPermission") // MainActivity asks for the permissions first.
class LeafLink(
    private val context: Context,
    private val client: LeafClient,
    private val onStep: (Step) -> Unit,
    private val onStatus: (String) -> Unit,
) {
    private val adapter = context.getSystemService(BluetoothManager::class.java).adapter
    private var gatt: BluetoothGatt? = null
    private var rx: BluetoothGattCharacteristic? = null
    private var mtu = 23
    private val pending = ArrayDeque<ByteArray>()
    private var writing = false
    private val lock = Any()

    fun start() {
        val scanner = adapter?.bluetoothLeScanner ?: return onStatus("Bluetooth is off")
        onStatus("Looking for a node")
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(LeafUuid.SERVICE)).build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setLegacy(false) // also hears LE Coded advertisements where supported
            .build()
        scanner.startScan(listOf(filter), settings, scan)
    }

    /** Fragments the core produced outside a GATT callback (for example after compose). */
    fun apply(step: Step) = handle(step)

    private fun handle(step: Step) {
        synchronized(lock) { pending.addAll(step.writes) }
        pump()
        onStep(Step(emptyList(), step.events))
    }

    /** One write without response at a time; the next goes on its callback. */
    private fun pump() {
        val g = gatt ?: return
        val c = rx ?: return
        val next = synchronized(lock) {
            if (writing || pending.isEmpty()) return
            writing = true
            pending.removeFirst()
        }
        val ok = if (Build.VERSION.SDK_INT >= 33) {
            g.writeCharacteristic(c, next, BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE) ==
                BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            c.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
            @Suppress("DEPRECATION")
            c.value = next
            @Suppress("DEPRECATION")
            g.writeCharacteristic(c)
        }
        if (!ok) synchronized(lock) {
            pending.addFirst(next)
            writing = false
        }
    }

    private val scan = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            // First node heard. Choosing by RSSI and the node's load beacon comes later.
            adapter?.bluetoothLeScanner?.stopScan(this)
            onStatus("Connecting to ${result.device.name ?: "a node"}")
            gatt = result.device.connectGatt(
                context, false, callback, BluetoothDevice.TRANSPORT_LE,
            )
        }
    }

    private fun drop() {
        gatt?.close()
        gatt = null
        rx = null
        synchronized(lock) {
            pending.clear()
            writing = false
        }
        handle(client.disconnected())
        onStatus("Disconnected")
        start()
    }

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, state: Int) {
            when (state) {
                BluetoothProfile.STATE_CONNECTED -> g.requestMtu(WANT_MTU)
                BluetoothProfile.STATE_DISCONNECTED -> drop()
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, newMtu: Int, status: Int) {
            mtu = newMtu
            g.discoverServices()
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            val s = g.getService(LeafUuid.SERVICE) ?: return g.disconnect()
            rx = s.getCharacteristic(LeafUuid.RX)
            val tx = s.getCharacteristic(LeafUuid.TX) ?: return g.disconnect()
            g.setCharacteristicNotification(tx, true)
            val d = tx.getDescriptor(LeafUuid.CCCD) ?: return g.disconnect()
            val on = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            if (Build.VERSION.SDK_INT >= 33) {
                g.writeDescriptor(d, on)
            } else {
                @Suppress("DEPRECATION")
                d.value = on
                @Suppress("DEPRECATION")
                g.writeDescriptor(d)
            }
        }

        override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, status: Int) {
            if (d.uuid != LeafUuid.CCCD || status != BluetoothGatt.GATT_SUCCESS) {
                return g.disconnect()
            }
            onStatus("Connected to ${g.device.name ?: "a node"}")
            handle(client.connected(mtu.toUInt()))
        }

        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            c: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            if (c.uuid == LeafUuid.TX) handle(client.received(value))
        }

        @Deprecated("Android 12 and earlier")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic) {
            if (c.uuid == LeafUuid.TX) handle(client.received(c.value))
        }

        override fun onCharacteristicWrite(
            g: BluetoothGatt,
            c: BluetoothGattCharacteristic,
            status: Int,
        ) {
            synchronized(lock) { writing = false }
            pump()
        }
    }
}
