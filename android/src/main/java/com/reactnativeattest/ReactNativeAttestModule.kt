package com.reactnativeattest

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.WritableMap
import java.math.BigInteger
import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.cert.Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import org.json.JSONArray
import org.json.JSONObject

/**
 * Android side of react-native-attest, built on Android Key Attestation.
 *
 * Android has no App Attest, so this mirrors Apple's flow with the pieces Google
 * documents: attest a hardware key once, then sign requests with it. The token
 * shape and key ID match iOS, so your server handles both the same way.
 *
 * Google documents the parts below. Each [n] is cited in the code where it
 * applies. Comments marked "Our choice" cover what Google leaves open.
 *
 * - [1] Key attestation: the certificate chain your server verifies, rooted at
 *   Google's attestation roots.
 *   https://developer.android.com/privacy-and-security/security-key-attestation
 * - [2] KeyGenParameterSpec.Builder.setAttestationChallenge(): puts the
 *   challenge in the key's certificate, at generation time. Up to 128 bytes.
 *   https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder
 * - [3] Android Keystore: keys that never leave secure hardware; check where a
 *   key lives with KeyInfo; StrongBox "is not necessary" for most apps; don't
 *   use the Keystore on the main thread.
 *   https://developer.android.com/privacy-and-security/keystore
 * - [4] Key attestation schema (AOSP): the fields in the certificate that the
 *   server reads, such as the challenge, security level and boot state.
 *   https://source.android.com/docs/security/features/keystore/attestation
 * - [5] Remote Key Provisioning (RKP): newer devices fetch their attestation
 *   keys from Google, so attesting can need a network. The only kind on
 *   devices launched with Android 16 and later.
 *   https://source.android.com/docs/core/ota/modular-system/remote-key-provisioning
 * - [6] KeyStoreException (API 33): whether a failure is transient, and when to
 *   retry.
 *   https://developer.android.com/reference/android/security/KeyStoreException
 *
 * Where Android has nothing like Apple's guidance, this follows Apple's, so the
 * library acts the same on both platforms: one key per install, used only once
 * your server accepts it, and a key that stops working is forgotten.
 *
 * Storage: the Android Keystore holds the key itself, so nothing else is
 * stored. It's removed when the app is uninstalled, and isn't backed up.
 */
class ReactNativeAttestModule(reactContext: ReactApplicationContext) :
  NativeReactNativeAttestSpec(reactContext) {

  override fun isSupported(promise: Promise) = submit(executor, promise) { hasHardwareKeystore() }

  // An unfinished key doesn't count: your server hasn't accepted it yet.
  override fun hasKey(promise: Promise) =
    submit(executor, promise) { aliases(loadKeyStore()).any { it !in unfinished } }

  override fun attest(challenge: String, promise: Promise) =
    submit(attestExecutor, promise) { attestKey(challenge) }

  override fun finishAttestation(keyId: String, outcome: String, promise: Promise) =
    submit(executor, promise) {
      finishKey(keyId, outcome == "accepted")
      null
    }

  override fun generateAssertion(challenge: String, body: String, promise: Promise) =
    submit(executor, promise) { signClientData(challenge, body) }

  override fun resetKey(promise: Promise) =
    submit(executor, promise) {
      val keyStore = loadKeyStore()
      aliases(keyStore).forEach { deleteQuietly(keyStore, it) }
      null
    }

  private fun attestKey(challenge: String): WritableMap {
    val keyStore = loadKeyStore()
    // [2]: the challenge is fixed into the certificate when the key is made, so
    // every attestation needs a new key (unlike iOS, which can re-attest one).
    // Our choice, following Apple: it isn't used for assertions until
    // finishAttestation() says your server accepted it; the old key stays
    // current until then.
    val alias = KEY_PREFIX + UUID.randomUUID()
    unfinished.add(alias)
    try {
      // Our choice: SHA-256 of the challenge's UTF-8 bytes, the same hash iOS
      // signs, so the server checks both the same way. It also keeps any
      // challenge within [2]'s 128-byte limit.
      val challengeHash = sha256(challenge.toByteArray(Charsets.UTF_8))
      // The key lives in the TEE, the phone's standard secure hardware. Not in
      // StrongBox: [3] says most apps don't need it, and it's slower, which
      // every generateAssertion() would feel.
      try {
        generateKey(alias, challengeHash)
      } catch (e: Exception) {
        throw generationError(e)
      }
      // Emulators make software keys, whose chains don't lead to Google's roots
      // [1], so the server would reject them. Fail here instead, like the iOS
      // Simulator does. The server must still check: a modified app can skip this.
      if (isSoftwareKey(keyStore, alias)) {
        throw AttestException("UNSUPPORTED", "This device has no secure hardware for keys")
      }

      // [1] step 1: the chain, leaf first, goes to your server to verify.
      val chain = keyStore.getCertificateChain(alias)
      if (chain == null || chain.size < 2) {
        throw AttestException("UNSUPPORTED", "Key attestation is not supported on this device")
      }
      val certificates = JSONArray()
      chain.forEach { certificates.put(base64(it.encoded)) }
      val keyId = keyId(chain[0])
      return Arguments.createMap().apply {
        putString("keyId", keyId)
        putString("token", token("attestation", keyId, challenge, "certificateChain", certificates))
      }
    } catch (e: Throwable) {
      deleteQuietly(keyStore, alias)
      unfinished.remove(alias)
      throw e
    }
  }

  /**
   * Called with your server's answer to the attestation, or when it couldn't be
   * reached. Our choice, following Apple's "discard a key your server fails to
   * verify": only an accepted key ever signs assertions.
   */
  private fun finishKey(keyId: String, accepted: Boolean) {
    val keyStore = loadKeyStore()
    val aliases = aliases(keyStore)
    // Not found: reset meanwhile, or finished already.
    val alias = aliases.firstOrNull { it in unfinished && keyIdOrNull(keyStore, it) == keyId } ?: return
    if (accepted) {
      // The new key replaces the old one, and any left by an attest() that
      // never finished (the app was closed first). Keys still being attested stay.
      aliases.filter { it != alias && it !in unfinished }.forEach { deleteQuietly(keyStore, it) }
    } else {
      // Rejected, or never reached your server. A new attestation needs a new
      // key anyway, so there's nothing to keep it for.
      deleteQuietly(keyStore, alias)
    }
    unfinished.remove(alias)
  }

  /**
   * Signs the client data (a one-time challenge plus the request body), like an
   * App Attest assertion. Our choice, the same as iOS: the client data is the
   * challenge, a newline, then the body, which your server rebuilds from the
   * token's challenge and the body it received. A plain ECDSA P-256 / SHA-256
   * signature over its UTF-8 bytes, which the server checks with the public key
   * from the attested certificate. Android keys have no counter, so the
   * single-use challenge is what stops replays.
   */
  private fun signClientData(challenge: String, body: String): String {
    val clientData = "$challenge\n$body"
    val keyStore = loadKeyStore()
    // Normally one key. Others are new keys your server hasn't accepted yet:
    // ones being attested now, which are skipped, and ones from an attest()
    // that never finished because the app was closed. Those are newer, so the
    // oldest key is current.
    val alias = aliases(keyStore)
      .filter { it !in unfinished }
      .minByOrNull { keyStore.getCreationDate(it)?.time ?: Long.MAX_VALUE }
      ?: throw if (hasHardwareKeystore()) {
        AttestException("NOT_ATTESTED", "No attested key")
      } else {
        // Same as iOS, so apps handle a device that can't attest the same way on both.
        AttestException("UNSUPPORTED", "This device has no secure hardware for keys")
      }

    val signature = try {
      val key = keyStore.getKey(alias, null) as? PrivateKey
        ?: throw UnrecoverableKeyException("$alias is not a private key")
      Signature.getInstance("SHA256withECDSA").run {
        initSign(key)
        update(clientData.toByteArray(Charsets.UTF_8))
        sign()
      }
    } catch (e: Exception) {
      // The key can't be used any more. Our choice, as on iOS: forget it and
      // report NOT_ATTESTED, so the library attests a new one.
      if (e is UnrecoverableKeyException || e is InvalidKeyException || isKeyGone(e)) {
        deleteQuietly(keyStore, alias)
        throw AttestException("NOT_ATTESTED", "The attested key is no longer valid", e)
      }
      throw e
    }

    return token("assertion", keyId(keyStore.getCertificate(alias)), challenge, "signature", base64(signature))
  }

  private fun submit(executor: ExecutorService, promise: Promise, operation: () -> Any?) {
    executor.execute {
      try {
        promise.resolve(operation())
      } catch (e: AttestException) {
        promise.reject(e.code, e.message, e.cause)
      } catch (e: Throwable) {
        // Catch everything so the promise always settles.
        promise.reject("FAILED", e.message ?: "Key attestation failed", e)
      }
    }
  }

  private fun hasHardwareKeystore(): Boolean =
    supported ?: probeHardwareKeystore().also { supported = it }

  /**
   * Makes a throwaway key without attestation and checks where it lives (with
   * KeyInfo, [3]). Unlike an attested key, this doesn't use up a Remote Key
   * Provisioning key [5], and needs no network.
   */
  private fun probeHardwareKeystore(): Boolean {
    val keyStore = loadKeyStore()
    val alias = "${ALIAS_PREFIX}probe.${UUID.randomUUID()}"
    return try {
      generateKey(alias, challenge = null)
      !isSoftwareKey(keyStore, alias)
    } catch (_: Exception) {
      false
    } finally {
      deleteQuietly(keyStore, alias)
    }
  }

  /**
   * Our choice: EC P-256 signing keys with SHA-256, the same kind App Attest
   * makes. Every TEE and StrongBox supports it [3], and the key ID can then be
   * defined exactly as Apple's. With a `challenge`, the key gets an attestation
   * certificate chain [2]; without one, it's a plain key.
   */
  private fun generateKey(alias: String, challenge: ByteArray?) {
    val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
      .apply { if (challenge != null) setAttestationChallenge(challenge) }
      .build()

    KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).run {
      initialize(spec)
      generateKeyPair()
    }
  }

  /**
   * Devices using Remote Key Provisioning fetch attestation keys from Google [5].
   * Without a network, or with the pool used up, generation fails with a
   * transient error. [6] (API 33+) says which: mapped to the same codes as
   * iOS, so apps handle both platforms alike.
   */
  private fun generationError(e: Throwable): AttestException {
    val message = e.message ?: "Key attestation failed"
    val keystoreError = keystoreError(e)
    if (keystoreError == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
      return AttestException("FAILED", message, e)
    }
    return when {
      // RETRY_AFTER_NEXT_REBOOT [6]: Google refuses keys to this OS version
      // until it's updated, so waiting and retrying won't help. Fails like a
      // device that can't attest.
      keystoreError.isTransientFailure && needsSystemUpdate(keystoreError) ->
        AttestException("UNSUPPORTED", "This device needs a system update before it can attest", e)
      keystoreError.isTransientFailure -> AttestException("SERVER_UNAVAILABLE", message, e)
      // Permanent [6]: the device isn't registered for attestation keys, or
      // Google refuses to issue them.
      keystoreError.numericErrorCode ==
        android.security.KeyStoreException.ERROR_ATTESTATION_KEYS_UNAVAILABLE ->
        AttestException("UNSUPPORTED", message, e)
      else -> AttestException("FAILED", message, e)
    }
  }

  private fun needsSystemUpdate(e: android.security.KeyStoreException): Boolean =
    Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
      e.retryPolicy == android.security.KeyStoreException.RETRY_AFTER_NEXT_REBOOT

  private fun isKeyGone(e: Throwable): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
    val code = keystoreError(e)?.numericErrorCode ?: return false
    return code == android.security.KeyStoreException.ERROR_KEY_DOES_NOT_EXIST ||
      code == android.security.KeyStoreException.ERROR_KEY_CORRUPTED
  }

  /** The Keystore's own error (API 33+), usually wrapped in a ProviderException. */
  private fun keystoreError(e: Throwable): android.security.KeyStoreException? {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return null
    return generateSequence(e) { it.cause }
      .take(10)
      .filterIsInstance<android.security.KeyStoreException>()
      .firstOrNull()
  }

  private class AttestException(val code: String, message: String, cause: Throwable? = null) :
    Exception(message, cause)

  companion object {
    const val NAME = NativeReactNativeAttestSpec.NAME
    private const val KEYSTORE = "AndroidKeyStore"
    // Never change this: keys already on users' devices are found by it, so a
    // new prefix would lose them all and force every device to attest again.
    private const val ALIAS_PREFIX = "react-native-attest."

    // Our choice: one key per install, not one per account as Apple suggests.
    // The library proves the app and the device, not the user; your server ties
    // users to the key. Never change this either.
    private const val KEY_PREFIX = "${ALIAS_PREFIX}default."

    // Our choice: background threads, as [3] asks (Keystore calls can be slow),
    // shared by every module instance, so calls never interleave, even across
    // reloads. Never shut down: a reload's new instance keeps using them.

    // attest() calls, one after the other, so two never make two keys. Only
    // attestation waits here: it can fetch keys from Google, and assertions
    // shouldn't queue behind that.
    private val attestExecutor = singleThread("react-native-attest.attest")

    // Everything else: assertions, finishing an attestation, resetting.
    private val executor = singleThread("react-native-attest")

    private fun singleThread(name: String): ExecutorService =
      Executors.newSingleThreadExecutor { task -> Thread(task, name).apply { isDaemon = true } }

    // Keys whose attestation hasn't finished: they don't sign assertions. Our
    // choice: kept in memory only, so the library stores nothing but keys.
    // After a restart such a key counts as unfinished by being newer than the
    // current one.
    private val unfinished: MutableSet<String> = ConcurrentHashMap.newKeySet()

    // isSupported() result; the hardware doesn't change while the app runs.
    @Volatile private var supported: Boolean? = null

    /**
     * True only when Android reports the key is outside secure hardware: [3]'s
     * KeyInfo.getSecurityLevel() on API 31+, isInsideSecureHardware() before.
     * An unknown answer doesn't block; the server's checks decide.
     */
    private fun isSoftwareKey(keyStore: KeyStore, alias: String): Boolean =
      try {
        val key = keyStore.getKey(alias, null) as PrivateKey
        val info = KeyFactory.getInstance(key.algorithm, KEYSTORE)
          .getKeySpec(key, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
          info.securityLevel == KeyProperties.SECURITY_LEVEL_SOFTWARE
        } else {
          @Suppress("DEPRECATION")
          !info.isInsideSecureHardware
        }
      } catch (_: Exception) {
        false
      }

    private fun loadKeyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    /** This install's keys. Normally one; see signClientData(). */
    private fun aliases(keyStore: KeyStore): List<String> =
      keyStore.aliases().toList().filter { it.startsWith(KEY_PREFIX) }

    private fun deleteQuietly(keyStore: KeyStore, alias: String) {
      try {
        keyStore.deleteEntry(alias)
      } catch (_: Exception) {
      }
    }

    /**
     * Our choice: Apple's key ID definition, SHA-256 of the uncompressed EC
     * point (0x04 ‖ X ‖ Y), base64. Android has no key ID of its own, and this
     * way the server stores and looks up keys the same on both platforms.
     */
    private fun keyId(certificate: Certificate): String {
      val key = certificate.publicKey as ECPublicKey
      val point = byteArrayOf(0x04) + key.w.affineX.toFixedBytes(32) + key.w.affineY.toFixedBytes(32)
      return base64(sha256(point))
    }

    private fun keyIdOrNull(keyStore: KeyStore, alias: String): String? =
      try {
        keyStore.getCertificate(alias)?.let { keyId(it) }
      } catch (_: Exception) {
        null
      }

    private fun BigInteger.toFixedBytes(size: Int): ByteArray {
      val bytes = toByteArray()
      return if (bytes.size >= size) bytes.copyOfRange(bytes.size - size, bytes.size)
      else ByteArray(size - bytes.size) + bytes
    }

    /**
     * Our choice: the same token format as iOS, base64 of JSON { platform, type,
     * keyId, challenge, ... }. `field` names the proof, `value`.
     */
    private fun token(type: String, keyId: String, challenge: String, field: String, value: Any): String {
      val payload = JSONObject()
        .put("platform", "android")
        .put("type", type)
        .put("keyId", keyId)
        .put("challenge", challenge)
        .put(field, value)
      return base64(payload.toString().toByteArray(Charsets.UTF_8))
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun base64(data: ByteArray): String = Base64.encodeToString(data, Base64.NO_WRAP)

  }
}
