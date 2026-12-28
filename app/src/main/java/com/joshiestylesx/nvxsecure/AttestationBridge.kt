package com.joshiestylesx.nvxsecure

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.webkit.JavascriptInterface
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.MessageDigest
import java.util.UUID
import java.security.spec.ECGenParameterSpec

class AttestationBridge(private val deviceId: String, private val alias: String = "nvx_attestation_key") {
    @JavascriptInterface
    fun signRequest(method: String, path: String, body: String): String = try {
        require(method == "POST")
        require(path in setOf("/api/activate", "/api/sensitivity/generate", "/api/sensitivity/drill", "/api/sensitivity/scores", "/api/sensitivity/calibrate"))
        require(body.length <= 20_000)
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val privateKey = store.getKey(alias, null) as? java.security.PrivateKey
            ?: error("Registered device key is missing")
        val timestamp = System.currentTimeMillis().toString()
        val nonce = UUID.randomUUID().toString().replace("-", "")
        val bodyHash = MessageDigest.getInstance("SHA-256").digest(body.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
        val canonical = listOf(method, path, timestamp, nonce, bodyHash).joinToString("\n")
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(canonical.toByteArray(Charsets.UTF_8))
        JSONObject().put("ok", true).put("deviceId", deviceId).put("timestamp", timestamp)
            .put("nonce", nonce).put("signature", Base64.encodeToString(signer.sign(), Base64.NO_WRAP)).toString()
    } catch (e: Exception) { JSONObject().put("ok", false).put("error", e.message ?: "Signing failed").toString() }

    companion object {
        private val BASE = BuildConfig.START_URL.trimEnd('/')
        private const val ALIAS = "nvx_attestation_key"

        fun enroll(context: Context): String {
            require(Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) { "Hardware attestation requires Android 7.0+" }
            val prefs = context.getSharedPreferences("nvx_device", Context.MODE_PRIVATE)
            prefs.getString("device_id", null)?.let { existing ->
                val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                if (ks.containsAlias(ALIAS)) return existing
                prefs.edit().clear().apply()
            }
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            // A previous enrollment may have generated a key but failed before the
            // server registered it. Such a key has no device record and cannot be
            // reused with a fresh attestation challenge, so safely replace it.
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
            val challengeJson = request("/api/device/challenge", "POST", "{}")
            val challengeId = challengeJson.getString("challengeId")
            val challenge = Base64.decode(challengeJson.getString("challenge"), Base64.DEFAULT)
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge).build()
            generator.initialize(spec); generator.generateKeyPair()
            val chain = ks.getCertificateChain(ALIAS) ?: error("Hardware attestation certificate chain unavailable")
            require(chain.size in 2..8)
            val certs = JSONArray(); chain.forEach { certs.put(Base64.encodeToString(it.encoded, Base64.NO_WRAP)) }
            val attestBody = JSONObject().put("challengeId", challengeId).put("certificateChain", certs).toString()
            val result = request("/api/device/attest", "POST", attestBody)
            val id = result.getString("deviceId")
            prefs.edit().putString("device_id", id).apply()
            return id
        }

        private fun request(path: String, method: String, body: String): JSONObject {
            val c = (URL(BASE + path).openConnection() as HttpURLConnection)
            c.requestMethod = method; c.connectTimeout = 12000; c.readTimeout = 20000
            c.setRequestProperty("Content-Type", "application/json")
            c.doOutput = true; c.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = c.responseCode
            val stream = if (code in 200..299) c.inputStream else c.errorStream
            val contentType = c.contentType ?: ""
            val text = stream.bufferedReader().use { it.readText() }
            c.disconnect()
            if (!contentType.contains("application/json", ignoreCase = true) || !text.trimStart().startsWith("{")) {
                error("Backend returned a non-JSON response (HTTP $code). Check the configured Render backend URL and /api/device route.")
            }
            val json = try { JSONObject(text) } catch (_: Exception) {
                error("Backend returned invalid JSON (HTTP $code).")
            }
            if (code !in 200..299) error(json.optString("error", "Device enrollment failed ($code)"))
            return json
        }
    }
}
