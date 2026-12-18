package com.decode.app.engine.signing

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.android.apksig.ApkSigner
import com.android.apksig.apk.ApkFormatException
import java.io.File
import java.io.FileInputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

class ApkSignerTool {

    data class SignResult(
        val success: Boolean,
        val signedFile: File? = null,
        val error: String? = null
    )

    fun signWithKeystore(
        inputApk: File,
        keystoreFile: File,
        keystorePassword: String,
        keyAlias: String,
        keyPassword: String
    ): SignResult {
        return try {
            val keyStore = KeyStore.getInstance(KeyStore.getDefaultType())
            FileInputStream(keystoreFile).use { fis ->
                keyStore.load(fis, keystorePassword.toCharArray())
            }

            val privateKey = keyStore.getKey(keyAlias, keyPassword.toCharArray()) as PrivateKey
            val certificate = keyStore.getCertificate(keyAlias) as X509Certificate

            sign(inputApk, privateKey, certificate, v3 = true)
        } catch (e: ApkFormatException) {
            SignResult(false, error = "Invalid APK format: ${e.message}")
        } catch (e: Exception) {
            SignResult(false, error = e.message)
        }
    }

    /**
     * Assina com uma chave padrao do proprio aparelho (Android Keystore).
     * O Keystore gera a chave RSA e o certificado autoassinado, sem precisar de BouncyCastle.
     */
    fun signWithDefaultKey(inputApk: File): SignResult {
        return try {
            val (privateKey, certificate) = defaultKey()
            sign(inputApk, privateKey, certificate, v3 = false)
        } catch (e: ApkFormatException) {
            SignResult(false, error = "Invalid APK format: ${e.message}")
        } catch (e: Exception) {
            SignResult(false, error = e.message)
        }
    }

    private fun sign(
        inputApk: File,
        privateKey: PrivateKey,
        certificate: X509Certificate,
        v3: Boolean
    ): SignResult {
        val outputApk = File(inputApk.parent, "signed_${inputApk.name}")
        val signerConfig = ApkSigner.SignerConfig.Builder(
            "CERT",
            privateKey,
            listOf(certificate)
        ).build()

        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(inputApk)
            .setOutputApk(outputApk)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(v3)
            .build()
            .sign()

        return SignResult(true, outputApk)
    }

    private fun defaultKey(): Pair<PrivateKey, X509Certificate> {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(DEFAULT_ALIAS)) {
            val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEYSTORE)
            gen.initialize(
                KeyGenParameterSpec.Builder(DEFAULT_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setKeySize(2048)
                    .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                    .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                    .setCertificateSubject(javax.security.auth.x500.X500Principal("CN=Decode Default Key"))
                    .build()
            )
            gen.generateKeyPair()
        }
        val key = ks.getKey(DEFAULT_ALIAS, null) as PrivateKey
        val cert = ks.getCertificate(DEFAULT_ALIAS) as X509Certificate
        return key to cert
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_ALIAS = "decode_default_signing_key"
    }
}
