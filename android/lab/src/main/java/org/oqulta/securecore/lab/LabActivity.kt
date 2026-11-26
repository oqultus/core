package org.oqulta.securecore.lab

import android.app.Activity
import android.content.Intent
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import org.oqulta.securecore.DsClient
import org.oqulta.securecore.DsClient.Companion.b64
import org.oqulta.securecore.DsClient.Companion.hex
import uniffi.securecore_ffi.IncomingMessage
import uniffi.securecore_ffi.SecureCoreDevice
import uniffi.securecore_ffi.ciphersuiteId
import uniffi.securecore_ffi.fingerprint
import uniffi.securecore_ffi.profileDescriptor
import uniffi.securecore_ffi.profileVersion
import uniffi.securecore_ffi.safetyNumber
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors

/**
 * SecureCore lab — a dev-only test screen, not product UI.
 *
 * Runs the two-device MLS exchange on a physical phone: device key → KeyPackages to the relay directory →
 * create a two-member MLS group with a peer from its fetched KeyPackage → Welcome → one application
 * message each way. Driven by the buttons or, for reproducible evidence runs, by adb:
 *
 *   adb shell am start -n com.pcm.securecore.lab/org.oqulta.securecore.lab.LabActivity \
 *       --es action create_group --es peer <peer device key>
 *   adb shell am start -n ... --es action send --es text "<message>"
 *   adb shell am start -n ... --es action status
 *
 * Every event is logged to logcat under tag SecureCoreLab; evidence lines start with "LAB ".
 * Received plaintext is logged on purpose: this lab exists to show it. The product never logs it.
 */
class LabActivity : Activity() {
    private lateinit var device: SecureCoreDevice
    private lateinit var client: DsClient
    private lateinit var logView: TextView
    private lateinit var peerInput: EditText
    private lateinit var textInput: EditText
    private val worker = Executors.newSingleThreadExecutor()
    private val pending = ArrayDeque<Intent>()
    private var pendingPeer: String? = null
    private var sendCounter = 0
    private var lastSent: Pair<List<String>, ByteArray>? = null
    private var substituteExpectedPeer: String? = null

    private val clock = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
        worker.execute {
            device = SecureCoreDevice.open(File(filesDir, "securecore.sqlite").absolutePath)
            // Optional dev relay override in the app's private files (pushed with `adb shell run-as`):
            // files/relay.json = {"url": "wss://…/mls/v1", "basic_auth": "user:password"}.
            // The credentials are only sent as an Authorization header, never logged.
            val override = File(filesDir, "relay.json").takeIf { it.exists() }?.let { JSONObject(it.readText()) }
            val relayUrl = override?.optString("url")?.takeIf { it.isNotEmpty() } ?: BuildConfig.RELAY_URL
            val auth = override?.optString("basic_auth")?.takeIf { it.isNotEmpty() }?.let {
                "Basic " + java.util.Base64.getEncoder().encodeToString(it.toByteArray(Charsets.UTF_8))
            }
            log("LAB RELAY $relayUrl auth=${if (auth != null) "basic" else "none"}")
            client = DsClient(device, relayUrl, listener, auth)
            log(
                "LAB START build=${BuildConfig.GIT_SHA} model=${Build.MANUFACTURER} ${Build.MODEL} " +
                    "android=${Build.VERSION.RELEASE} sdk=${Build.VERSION.SDK_INT} " +
                    "suite=0x%04x".format(ciphersuiteId().toInt()) +
                    " at_rest_sealed=${device.atRestSealed()}"
            )
            log("LAB PROFILE ${profileDescriptor()}")
            log("LAB DEVICE_KEY ${client.deviceKey} fingerprint=\"${fingerprint(device.publicKey())}\"")
            battery("start")
            logGroups()
            client.connect()
        }
        intent?.let { enqueue(it) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        enqueue(intent)
    }

    override fun onDestroy() {
        worker.execute { if (::client.isInitialized) client.close() }
        super.onDestroy()
    }

    private fun enqueue(intent: Intent) {
        if (intent.getStringExtra("action") == null) return
        worker.execute {
            pending.addLast(intent)
            drain()
        }
    }

    // Runs on the worker thread.
    private fun drain() {
        if (!::client.isInitialized || !client.authed) return
        while (pending.isNotEmpty()) {
            val i = pending.removeFirst()
            when (i.getStringExtra("action")) {
                "create_group" -> createGroup(i.getStringExtra("peer").orEmpty().trim())
                "expect_peer" -> expectPeer(i.getStringExtra("peer").orEmpty().trim(), i.getStringExtra("expect_fingerprint"))
                "send" -> send(i.getStringExtra("text").orEmpty())
                "status" -> logGroups()
                "verify" -> verify(i.getStringExtra("expect_peer_fingerprint"))
                "attack_tamper" -> attackTamper()
                "attack_replay" -> attackReplay()
                "attack_substitute" -> attackSubstitute(i.getStringExtra("peer").orEmpty().trim(), i.getStringExtra("decoy").orEmpty().trim())
                "battery" -> battery("now")
                else -> log("unknown action ${i.getStringExtra("action")}")
            }
        }
    }

    private fun createGroup(peer: String) {
        if (peer.isEmpty()) return log("create_group: no peer key")
        pendingPeer = peer
        log("LAB KP_FETCH for=$peer")
        client.fetchKeyPackage(peer)
    }

    private fun send(text: String) {
        val group = device.groups().lastOrNull() ?: return log("send: no group yet")
        val own = device.publicKey()
        val to = device.groupMembers(group).filterNot { it.contentEquals(own) }.map { b64(it) }
        val t0 = System.nanoTime()
        val ct = device.encrypt(group, text.toByteArray(Charsets.UTF_8))
        val encMs = (System.nanoTime() - t0) / 1e6
        sendCounter += 1
        lastSent = to to ct
        log(
            "LAB SENT group=${hex(group).take(16)} to=${to.joinToString(",")} " +
                "ciphertext_bytes=${ct.size} ciphertext_sha256=${sha256(ct).take(16)} encrypt_ms=%.2f text=\"$text\"".format(encMs)
        )
        client.submit(to, "message", ct, "m$sendCounter")
    }

    /**
     * Verify-before-join: the user adds a contact by its device key and the fingerprint read from the
     * contact's own screen (out of band). Only if they match is the key marked as expected, which is
     * what lets SecureCore accept that contact's Welcome.
     */
    private fun expectPeer(peer: String, expectedFingerprint: String?) {
        if (peer.isEmpty() || expectedFingerprint == null) return log("expect_peer: need peer and expect_fingerprint")
        val key = DsClient.unb64(peer)
        val fp = fingerprint(key)
        if (fp != expectedFingerprint.trim()) {
            log("LAB EXPECT_PEER_REFUSED $peer fingerprint=\"$fp\" does not match the out-of-band value \"$expectedFingerprint\"")
            return
        }
        val accepted = device.expectPeer(key)
        log("LAB EXPECT_PEER $peer fingerprint=\"$fp\" matches the out-of-band value; peer is expected")
        accepted.delivered.forEach { listener.onIncoming(it) }
        accepted.rejected.forEach { log("LAB REJECTED (held item) error=$it") }
        accepted.interrupted?.let { log("LAB HELD_RELEASE_INTERRUPTED error=$it") }
    }

    /** Identity verification: values for out-of-band comparison. */
    private fun verify(expectedPeerFingerprint: String?) {
        val group = device.groups().lastOrNull() ?: return log("verify: no group yet")
        val own = device.publicKey()
        val peer = device.groupMembers(group).firstOrNull { !it.contentEquals(own) }
            ?: return log("verify: no peer in group")
        val peerFp = fingerprint(peer)
        log(
            "LAB VERIFY own_key=${b64(own)} own_fingerprint=\"${fingerprint(own)}\" " +
                "peer_key=${b64(peer)} peer_fingerprint=\"$peerFp\" " +
                "safety_number=\"${safetyNumber(own, peer)}\" " +
                "epoch=${device.groupEpoch(group)} epoch_authenticator=${hex(device.groupEpochAuthenticator(group)).take(32)} " +
                "profile=${profileVersion()}"
        )
        if (expectedPeerFingerprint != null) {
            val ok = expectedPeerFingerprint.trim() == peerFp
            log(
                if (ok) "LAB VERIFY_MATCH peer fingerprint equals the value read from the peer device"
                else "LAB VERIFY_MISMATCH expected=\"$expectedPeerFingerprint\" actual=\"$peerFp\" — conversation NOT trusted"
            )
        }
    }

    /** Live attack 2: bit-flipped ciphertext through the relay; the peer must reject it. */
    private fun attackTamper() {
        val group = device.groups().lastOrNull() ?: return log("attack_tamper: no group")
        val own = device.publicKey()
        val to = device.groupMembers(group).filterNot { it.contentEquals(own) }.map { b64(it) }
        val ct = device.encrypt(group, "LAB attack2: this ciphertext was tampered with".toByteArray())
        ct[ct.size - 5] = (ct[ct.size - 5].toInt() xor 0x01).toByte()
        log("LAB ATTACK2 SENT tampered ciphertext bytes=${ct.size} sha256=${sha256(ct).take(16)} (one bit flipped at offset ${ct.size - 5})")
        client.submit(to, "message", ct, "attack2")
    }

    /** Live attack 3: re-submit the last ciphertext the peer already processed. */
    private fun attackReplay() {
        val (to, ct) = lastSent ?: return log("attack_replay: nothing sent yet")
        log("LAB ATTACK3 REPLAY of ciphertext sha256=${sha256(ct).take(16)} bytes=${ct.size}")
        client.submit(to, "message", ct, "attack3")
    }

    /** Live attack 1: ask the directory for `decoy` but present its KeyPackage as `peer`. */
    private fun attackSubstitute(peer: String, decoy: String) {
        if (peer.isEmpty() || decoy.isEmpty()) return log("attack_substitute: need peer and decoy")
        substituteExpectedPeer = peer
        pendingPeer = decoy
        log("LAB ATTACK1 fetching KeyPackage of $decoy, to be presented as $peer")
        client.fetchKeyPackage(decoy)
    }

    private fun battery(tag: String) {
        val bm = getSystemService(BATTERY_SERVICE) as android.os.BatteryManager
        log(
            "LAB BATTERY $tag level=${bm.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CAPACITY)}% " +
                "charge_uAh=${bm.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER)} " +
                "current_now_uA=${bm.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CURRENT_NOW)} " +
                "charging=${bm.isCharging}"
        )
    }

    private fun logGroups() {
        val groups = device.groups()
        log("LAB GROUPS count=${groups.size} pending_invitations=${device.pendingInvitations().size}")
        for (g in groups) {
            val members = device.groupMembers(g).joinToString(",") { b64(it) }
            log(
                "LAB GROUP id=${hex(g)} epoch=${device.groupEpoch(g)} " +
                    "suite=0x%04x".format(device.groupCiphersuite(g).toInt()) + " members=$members"
            )
        }
    }

    private val listener = object : DsClient.Listener {
        override fun onLog(line: String) = log(line)

        override fun onAuthed() {
            worker.execute {
                client.refillIfLow()
                drain()
            }
        }

        override fun onIncoming(message: IncomingMessage) {
            when (message) {
                is IncomingMessage.Joined -> log(
                    "LAB JOINED group=${hex(message.groupId)} members=" +
                        message.members.joinToString(",") { b64(it) }
                )
                is IncomingMessage.Application -> log(
                    "LAB RECEIVED group=${hex(message.groupId).take(16)} sender=${b64(message.sender)} " +
                        "text=\"${String(message.plaintext, Charsets.UTF_8)}\""
                )
            }
        }

        override fun onKeyPackage(forKey: String, keyPackage: ByteArray) {
            worker.execute {
                substituteExpectedPeer?.let { expected ->
                    // Live identity-substitution check: the directory returned the decoy's KeyPackage, but
                    // the user expects `expected` (as if the relay had answered with someone else's key).
                    substituteExpectedPeer = null
                    pendingPeer = null
                    try {
                        device.createGroupWithPeer(keyPackage, DsClient.unb64(expected))
                        log("LAB ATTACK1 NOT DETECTED (accepted ${forKey}'s KeyPackage as $expected)")
                    } catch (e: Exception) {
                        log("LAB ATTACK1 REJECTED substituted KeyPackage of $forKey presented as $expected: ${e.javaClass.simpleName}: ${e.message}")
                    }
                    log("LAB GROUPS after attack1 count=${device.groups().size}")
                    return@execute
                }
                if (forKey != pendingPeer) return@execute log("unexpected KeyPackage for $forKey")
                pendingPeer = null
                try {
                    val t0 = System.nanoTime()
                    val created = device.createGroupWithPeer(keyPackage, DsClient.unb64(forKey))
                    val ms = (System.nanoTime() - t0) / 1e6
                    log(
                        "LAB GROUP_CREATED group=${hex(created.groupId)} peer=$forKey " +
                            "key_package_bytes=${keyPackage.size} welcome_bytes=${created.welcome.size} " +
                            "commit_bytes=${created.commitLen} create_group_ms=%.2f ".format(ms) +
                            "suite=0x%04x".format(device.groupCiphersuite(created.groupId).toInt())
                    )
                    client.submit(listOf(forKey), "welcome", created.welcome, "welcome")
                } catch (e: Exception) {
                    log("LAB GROUP_CREATE_FAILED ${e.javaClass.simpleName}: ${e.message}")
                }
            }
        }

        override fun onRelayError(frame: JSONObject) = log("relay: $frame")
    }

    private fun sha256(b: ByteArray): String =
        hex(java.security.MessageDigest.getInstance("SHA-256").digest(b))

    private fun log(line: String) {
        val stamped = "${clock.format(Date())} $line"
        Log.i(TAG, stamped)
        runOnUiThread { logView.append(stamped + "\n") }
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(24, 48, 24, 24) }
        root.addView(TextView(this).apply {
            text = "SecureCore lab (dev only) — MLS 0x004E via ${BuildConfig.RELAY_URL}"
        })
        peerInput = EditText(this).apply { hint = "peer device key (base64url)" }
        textInput = EditText(this).apply { hint = "message" }
        root.addView(peerInput)
        root.addView(Button(this).apply {
            text = "Create group with peer"
            setOnClickListener { enqueue(Intent().putExtra("action", "create_group").putExtra("peer", peerInput.text.toString())) }
        })
        root.addView(textInput)
        root.addView(Button(this).apply {
            text = "Send"
            setOnClickListener { enqueue(Intent().putExtra("action", "send").putExtra("text", textInput.text.toString())) }
        })
        logView = TextView(this).apply { typeface = Typeface.MONOSPACE; textSize = 10f; setTextIsSelectable(true) }
        root.addView(ScrollView(this).apply { addView(logView) }, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    companion object {
        const val TAG = "SecureCoreLab"
    }
}
