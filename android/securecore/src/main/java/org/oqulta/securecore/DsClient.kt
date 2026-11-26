package org.oqulta.securecore

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import uniffi.securecore_ffi.DeliveryOutcome
import uniffi.securecore_ffi.IncomingMessage
import uniffi.securecore_ffi.SecureCoreDevice
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * Client for the relay's MLS Delivery Service (`/mls/v1`, see OqultaRelay.MlsSocket in
 * the oQulta relay). It moves opaque MLS bytes between the relay and [SecureCoreDevice]; it
 * never sees a key or a plaintext except what [SecureCoreDevice.processIncoming] returns to the
 * caller.
 *
 * Every delivered envelope goes through SecureCore's shared delivery policy
 * ([SecureCoreDevice.processDelivery], the same Rust code on Android and iOS) and is acked only
 * afterwards, for every outcome except `Held`:
 * - Processed: shown;
 * - PendingInvitation / PendingMessage: kept by SecureCore until the user adds the contact
 *   (`LAB INVITATION_HELD`, `LAB EARLY_MESSAGE_HELD`);
 * - Rejected: shown as `LAB REJECTED` (fail closed, never silent);
 * - Held (storage error, poisoned lock): NOT acked; the relay keeps the only copy (`LAB HELD`).
 * A Rust panic (UniFFI InternalException) is held too and closes the connection; the core's
 * persisted attempt counter drops such a delivery after repeated failures.
 */
class DsClient(
    private val device: SecureCoreDevice,
    private val url: String,
    private val listener: Listener,
    /** Optional `Authorization` header value (e.g. a dev relay behind Caddy basic-auth). Never logged. */
    private val authorization: String? = null,
) {
    interface Listener {
        /** A line for the operator log. */
        fun onLog(line: String)
        /** Authenticated; the backlog flush follows. */
        fun onAuthed()
        /** SecureCore processed an incoming MLS message. */
        fun onIncoming(message: IncomingMessage)
        /** A peer's KeyPackage arrived from the directory. */
        fun onKeyPackage(forKey: String, keyPackage: ByteArray)
        /** A request was refused by the relay. */
        fun onRelayError(frame: JSONObject)
    }

    private val http = OkHttpClient.Builder()
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .pingInterval(20, TimeUnit.SECONDS)
        .build()

    @Volatile private var socket: WebSocket? = null
    @Volatile var authed: Boolean = false
        private set

    val deviceKey: String = b64(device.publicKey())

    fun connect() {
        val req = Request.Builder().url(url).apply {
            authorization?.let { header("Authorization", it) }
        }.build()
        socket = http.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                listener.onLog("relay connected $url")
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                try {
                    handle(webSocket, JSONObject(text))
                } catch (e: Exception) {
                    listener.onLog("frame error: ${e.javaClass.simpleName}: ${e.message}")
                }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                authed = false
                listener.onLog("relay closed $code $reason")
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                authed = false
                listener.onLog("relay failure: ${t.javaClass.simpleName}: ${t.message}")
            }
        })
    }

    fun close() {
        socket?.close(1000, "bye")
        socket = null
        authed = false
    }

    private fun handle(ws: WebSocket, f: JSONObject) {
        when (f.optString("t")) {
            "challenge" -> {
                val nonce = unb64(f.getString("nonce"))
                val sig = device.signRelayChallenge(nonce)
                ws.send(JSONObject().put("t", "auth").put("publicKey", deviceKey)
                    .put("signature", b64(sig)).toString())
            }
            "auth_ok" -> {
                authed = true
                listener.onLog("relay auth_ok as $deviceKey")
                listener.onAuthed()
            }
            "auth_err" -> listener.onLog("relay auth_err")
            "deliver" -> {
                val id = f.getString("id")
                val kind = f.getString("kind")
                val payload = unb64(f.getString("payload"))
                listener.onLog("deliver id=$id kind=$kind bytes=${payload.size}")
                val t0 = System.nanoTime()
                // The ack decision is SecureCore's shared delivery policy (the same Rust code on
                // every platform): ack everything except Held.
                val outcome = try {
                    device.processDelivery(id, payload)
                } catch (e: Exception) {
                    // A Rust panic surfaces as UniFFI InternalException: keep the envelope (the core's
                    // persisted attempt counter drops it after repeated failures) and stop.
                    listener.onLog("LAB HELD id=$id kind=$kind (not acked) error=${e.javaClass.simpleName}: ${e.message} — closing; restart the app")
                    close()
                    return
                }
                val ms = (System.nanoTime() - t0) / 1e6
                when (outcome) {
                    is DeliveryOutcome.Processed -> {
                        listener.onLog("process_ms=%.2f kind=$kind bytes=${payload.size}".format(ms))
                        listener.onIncoming(outcome.message)
                        // A join releases messages that arrived before the Welcome, in order.
                        outcome.released.delivered.forEach { listener.onIncoming(it) }
                        outcome.released.rejected.forEach { listener.onLog("LAB REJECTED (held item) error=$it") }
                        outcome.released.interrupted?.let { listener.onLog("LAB HELD_RELEASE_INTERRUPTED error=$it") }
                    }
                    is DeliveryOutcome.PendingInvitation -> listener.onLog(
                        "LAB INVITATION_HELD id=$id from=${b64(outcome.inviter)} group=${hex(outcome.groupId).take(16)} " +
                            "(kept until the user adds this contact)"
                    )
                    is DeliveryOutcome.PendingMessage -> listener.onLog(
                        "LAB EARLY_MESSAGE_HELD id=$id group=${hex(outcome.groupId).take(16)} (delivered after the join)"
                    )
                    is DeliveryOutcome.Rejected -> listener.onLog(
                        "LAB REJECTED id=$id kind=$kind bytes=${payload.size} error=${outcome.reason}"
                    )
                    is DeliveryOutcome.Held -> {
                        listener.onLog("LAB HELD id=$id kind=$kind (not acked; relay keeps it) error=${outcome.reason}")
                        return
                    }
                }
                ws.send(JSONObject().put("t", "ack").put("id", id).toString())
            }
            "flush_done" -> listener.onLog("flush_done count=${f.optInt("count")}")
            "kp" -> listener.onKeyPackage(f.getString("for"), unb64(f.getString("key_package")))
            "kp_published" -> listener.onLog("kp_published count=${f.optInt("count")}")
            "kp_count" -> {
                val n = f.optInt("count")
                listener.onLog("kp_count=$n")
                if (n < 5) publishKeyPackages(10, lastResort = true)
            }
            "submitted" -> listener.onLog("submitted ref=${f.opt("ref")} count=${f.optInt("count")}")
            "pong" -> Unit
            else -> listener.onRelayError(f)
        }
    }

    /** Publish `count` one-time KeyPackages (and a real last-resort one). */
    fun publishKeyPackages(count: Int, lastResort: Boolean) {
        val t0 = System.nanoTime()
        val kps = device.newKeyPackages(count.toUInt())
        val ms = (System.nanoTime() - t0) / 1e6
        listener.onLog("key_package_gen count=$count total_ms=%.2f per_kp_ms=%.2f bytes=${kps.firstOrNull()?.size}".format(ms, ms / count))
        val oneTime = JSONArray()
        kps.forEach { oneTime.put(b64(it)) }
        val frame = JSONObject().put("t", "kp_publish").put("key_packages", oneTime)
        if (lastResort) frame.put("last_resort", b64(device.newLastResortKeyPackage()))
        send(frame)
    }

    fun refillIfLow() = send(JSONObject().put("t", "kp_count"))

    fun fetchKeyPackage(deviceKey: String) =
        send(JSONObject().put("t", "kp_fetch").put("for", deviceKey))

    fun submit(to: List<String>, kind: String, payload: ByteArray, ref: String) = send(
        JSONObject().put("t", "submit").put("ref", ref).put("to", JSONArray(to))
            .put("kind", kind).put("payload", b64(payload))
    )

    private fun send(frame: JSONObject) {
        val s = socket
        if (s == null || !authed) {
            listener.onLog("not connected; dropped ${frame.optString("t")}")
            return
        }
        s.send(frame.toString())
    }

    companion object {
        fun b64(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
        fun unb64(s: String): ByteArray = Base64.getUrlDecoder().decode(s)
        fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
    }
}
