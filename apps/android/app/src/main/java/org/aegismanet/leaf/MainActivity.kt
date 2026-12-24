// Spike UI: link status, compose, outbox and inbox, and creating a person identity.
// Plain views, no Compose, to keep the dependency list short.

package org.aegismanet.leaf

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Bitmap
import android.graphics.Color
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import uniffi.am_phone.ClientEvent
import uniffi.am_phone.LeafClass
import uniffi.am_phone.LeafClient
import uniffi.am_phone.LeafDestination
import uniffi.am_phone.OutboxState
import uniffi.am_phone.Step
import uniffi.am_phone.createPerson
import uniffi.am_phone.qrCode
import uniffi.am_phone.suggestHandleName

class MainActivity : Activity() {
    private lateinit var client: LeafClient
    private lateinit var link: LeafLink
    private lateinit var keys: Keys
    private val prefs by lazy { getSharedPreferences("app", MODE_PRIVATE) }
    private val inbox = mutableListOf<String>()

    private lateinit var status: TextView
    private lateinit var nodeView: TextView
    private lateinit var person: TextView
    private lateinit var qrView: ImageView
    private lateinit var outboxView: TextView
    private lateinit var inboxView: TextView

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        keys = Keys(this)
        client = LeafClient(
            keys.nodeSeed(),
            prefs.getLong("next-seq", 1).toUInt(),
            prefs.getString("display-name", null),
            false,
        )
        client.setCallsign(prefs.getString("callsign", null))
        buildUi()
        link = LeafLink(
            this, client,
            onStep = { s -> runOnUiThread { apply(s) } },
            onStatus = { s -> runOnUiThread { status.text = s } },
        )
        val need = if (Build.VERSION.SDK_INT >= 31) {
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        if (need.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }) {
            link.start()
        } else {
            requestPermissions(need, 1)
        }
    }

    override fun onRequestPermissionsResult(code: Int, p: Array<String>, r: IntArray) {
        if (r.isNotEmpty() && r.all { it == PackageManager.PERMISSION_GRANTED }) {
            link.start()
        } else {
            status.text = "Bluetooth permission needed"
        }
    }

    private fun apply(s: Step) {
        for (e in s.events) {
            when (e) {
                is ClientEvent.Ready -> nodeView.text = "Node ${e.nodeId}"
                is ClientEvent.Closed -> nodeView.text = "No node"
                is ClientEvent.Message -> inbox.add(0, "${e.senderName ?: e.fromNode}: ${e.body}")
                is ClientEvent.Outbox -> {}
            }
        }
        prefs.edit().putLong("next-seq", client.nextSeq().toLong()).apply()
        refresh()
    }

    private fun refresh() {
        outboxView.text = client.outbox().joinToString("\n") { "${it.body}  (${describe(it.state)})" }
        inboxView.text = inbox.joinToString("\n")
    }

    private fun describe(s: OutboxState) = when (s) {
        is OutboxState.Queued -> "waiting for a node"
        is OutboxState.Sent -> "sending"
        is OutboxState.HandedOff -> "with the node"
        is OutboxState.InMesh -> "in the mesh"
        is OutboxState.Refused -> "not sent: ${s.reason}"
    }

    /** The address as a QR code, four white modules of margin, scaled without smoothing. */
    private fun showQr(address: String?) {
        if (address == null) return
        val q = try { qrCode(address) } catch (e: Exception) { return }
        val n = q.size.toInt()
        val side = n + 8
        val bmp = Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888)
        bmp.eraseColor(Color.WHITE)
        for (y in 0 until n) for (x in 0 until n) {
            if (q.modules[y * n + x].toInt() == 1) bmp.setPixel(x + 4, y + 4, Color.BLACK)
        }
        qrView.setImageBitmap(Bitmap.createScaledBitmap(bmp, side * 12, side * 12, false))
    }

    private fun buildUi() {
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 48, 32, 32)
        }
        fun label(t: String) = TextView(this).apply { text = t }.also { col.addView(it) }
        status = label("Starting")
        nodeView = label("No node")
        label("This phone ${client.nodeId()}")

        // The whole address, number included: others may share the name.
        person = label(prefs.getString("address", null) ?: "No identity yet").apply {
            setTextIsSelectable(true)
            typeface = android.graphics.Typeface.MONOSPACE
        }
        Button(this).apply {
            text = "Copy address"
            setOnClickListener {
                prefs.getString("address", null)?.let { a ->
                    getSystemService(ClipboardManager::class.java)
                        .setPrimaryClip(ClipData.newPlainText("AegisMANET address", a))
                }
            }
        }.also { col.addView(it) }
        qrView = ImageView(this).apply {
            contentDescription = "QR code of your address"
            adjustViewBounds = true
            maxWidth = 600
        }.also { col.addView(it) }
        showQr(prefs.getString("address", null))
        val name = EditText(this).apply { hint = "Your name" }.also { col.addView(it) }
        Button(this).apply {
            text = "Create identity"
            setOnClickListener {
                val n = name.text.toString()
                try {
                    val p = createPerson(
                        suggestHandleName(n),
                        (System.currentTimeMillis() / 60000).toUInt(),
                    )
                    keys.store(Keys.ROOT, p.rootSeed)
                    keys.store(Keys.DEVICE, p.deviceSeed)
                    keys.store(Keys.ARCHIVE, p.archiveSecret)
                    prefs.edit().putString("address", p.address).putString("display-name", n).apply()
                    person.text = p.address
                    showQr(p.address)
                } catch (e: Exception) {
                    person.text = e.toString()
                }
            }
        }.also { col.addView(it) }

        val call = EditText(this).apply {
            hint = "Amateur callsign, only if you hold a licence"
            setText(prefs.getString("callsign", ""))
        }.also { col.addView(it) }
        Button(this).apply {
            text = "Save callsign"
            setOnClickListener {
                val c = call.text.toString().trim()
                prefs.edit().putString("callsign", c).apply()
                client.setCallsign(c)
            }
        }.also { col.addView(it) }

        val cls = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@MainActivity, android.R.layout.simple_spinner_dropdown_item,
                listOf("Chat", "Reunification", "SOS"),
            )
        }.also { col.addView(it) }
        val to = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@MainActivity, android.R.layout.simple_spinner_dropdown_item,
                listOf("Node", "Channel", "Nearby"),
            )
        }.also { col.addView(it) }
        val target = EditText(this).apply { hint = "Node id or channel name" }.also { col.addView(it) }
        val body = EditText(this).apply { hint = "Message" }.also { col.addView(it) }
        val error = label("")
        Button(this).apply {
            text = "Send"
            setOnClickListener {
                val c = listOf(LeafClass.CHAT, LeafClass.REUNIFICATION, LeafClass.SOS)[cls.selectedItemPosition]
                val d = when (to.selectedItemPosition) {
                    0 -> LeafDestination.Node(target.text.toString())
                    1 -> LeafDestination.Channel(target.text.toString())
                    else -> LeafDestination.Neighbourhood(3u)
                }
                try {
                    val s = client.sendText(c, d, body.text.toString(), System.currentTimeMillis().toULong())
                    link.apply(s)
                    body.setText("")
                    error.text = ""
                } catch (e: Exception) {
                    error.text = e.toString()
                }
            }
        }.also { col.addView(it) }

        label("Outbox")
        outboxView = label("")
        label("Inbox")
        inboxView = label("")
        setContentView(ScrollView(this).apply { addView(col) })
    }
}
