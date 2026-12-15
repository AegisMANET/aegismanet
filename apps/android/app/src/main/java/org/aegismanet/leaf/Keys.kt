// Secrets wrapped by an Android Keystore key and kept in private preferences.
//
// Spike limit: the root seed is wrapped by the same key as the node seed. The app must
// move it under a key that needs the user's authentication on every use
// (setUserAuthenticationParameters(0, BIOMETRIC_STRONG or DEVICE_CREDENTIAL)) with a
// BiometricPrompt, as the iOS app does with the Keychain; see docs/design/phone-app.md.

package org.aegismanet.leaf

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class Keys(context: Context) {
    private val prefs = context.getSharedPreferences("keys", Context.MODE_PRIVATE)

    private fun wrapKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build(),
        )
        return g.generateKey()
    }

    fun store(name: String, secret: ByteArray) {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, wrapKey())
        val blob = c.iv + c.doFinal(secret)
        prefs.edit().putString(name, Base64.encodeToString(blob, Base64.NO_WRAP)).apply()
    }

    fun load(name: String): ByteArray? {
        val blob = prefs.getString(name, null)?.let { Base64.decode(it, Base64.NO_WRAP) }
            ?: return null
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, blob, 0, 12))
        return c.doFinal(blob, 12, blob.size - 12)
    }

    /** The phone's node key seed, made on first use. */
    fun nodeSeed(): ByteArray = load(NODE) ?: uniffi.am_phone.newNodeSeed().also { store(NODE, it) }

    companion object {
        private const val ALIAS = "aegis-seeds"
        const val NODE = "node-seed"
        const val ROOT = "person-root-seed"
        const val DEVICE = "person-device-seed"
        const val ARCHIVE = "person-archive-secret"
    }
}
