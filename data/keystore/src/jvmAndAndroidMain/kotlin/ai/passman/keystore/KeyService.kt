package ai.passman.keystore

import ai.passman.logging.KLogger
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import java.io.File
import java.io.FileOutputStream
import java.security.*
import javax.crypto.KeyGenerator

private const val KEY_LENGTH = 2048 // 1024 //256 // 2048 //
private const val KEY_LENGTH_AES = 256

object KeyService {
    fun createSecretKey(
        keyStoreInfo: KeyStoreInfo,
        keyAlias: String,
        password: CharArray
    ): Key {
        KLogger.i { "new key, $keyAlias" }

        val secretKey = when (keyStoreInfo.type) {
            KeyStoreType.ANDROID -> {
                val keyPair = createAESKey()
                //setAndroidKeyStoreEntry(keyStore, keyAlias, keyPair)
                keyPair
            }
            KeyStoreType.PKCS12 -> {
                val keyPair = createRSAKeys()
                // setPKSC12KeyStoreEntry(keyStore, keyAlias, keyPair, password)
                keyPair.private
            }
            else -> {
                val keyPair = createRSAKeys()
                // setAndroidKeyStoreEntry(keyStore, keyAlias, keyPair)
                keyPair.private
            }
        }

//        when (keyStoreInfo.type) {
//            KeyStoreType.ANDROID -> Unit
//            else -> {
//                val fileOut = FileOutputStream(File(keyStoreInfo.path, keyStoreInfo.name))
//                keyStore?.store(fileOut, password)
//                fileOut.close()
//            }
//        }

        return secretKey
    }

    fun createPublicKey(
        keyStoreInfo: KeyStoreInfo,
        keyAlias: String,
    ): Key {
        KLogger.i { "new key, $keyAlias" }

        val publicKey = when (keyStoreInfo.type) {
            KeyStoreType.ANDROID -> {
                val keyPair = createAESKey() //createRSAKeys()
                //setAndroidKeyStoreEntry(keyStore, keyAlias, keyPair)
                keyPair
            }
            KeyStoreType.PKCS12 -> {
                val keyPair = createRSAKeys()
                val key = keyPair.public
                // setPKSC12KeyStoreEntry(keyStore, keyAlias, keyPair, keyPassword)
                key
            }
            else -> {
                val keyPair = createRSAKeys()
                // val key = createSecretKey(password)
                val key = keyPair.public
                //setAndroidKeyStoreEntry(keyStore, keyAlias, keyPair)
                // setPKSC12KeyStoreEntry(keyStore, keyAlias, keyPair, keyPassword)
                key
            }
        }

        when (keyStoreInfo.type) {
            KeyStoreType.ANDROID -> Unit
            else -> {
                val fileOut = FileOutputStream(File(keyStoreInfo.path, keyStoreInfo.name))
                // keyStore.store(fileOut, keyPassword)
                fileOut.close()
            }
        }

        return publicKey
    }


    fun createRSAKeys(): KeyPair {
        // Conscrypt ("AndroidOpenSSL") runs RSA keygen natively — several times faster than
        // BouncyCastle's Java implementation, which is what the plain lookup resolves to on
        // Android because JvmKeyStoreClient pins BC at provider position 1. The generated pair is
        // provider-neutral; consumers only read the standard RSA key interfaces.
        val keyGen = Security.getProvider("AndroidOpenSSL")
            ?.let { KeyPairGenerator.getInstance("RSA", it) }
            ?: KeyPairGenerator.getInstance("RSA")
        keyGen.initialize(KEY_LENGTH, SecureRandom())
        return keyGen.genKeyPair()
//        val publicKey = keypair.public as RSAPublicKey
//        val privateKey = keypair.private as RSAPrivateCrtKey
//
//        val keyFactory = KeyFactory.getInstance("RSA")
//
//        return KeyPair(
//            keyFactory.generatePublic(
//                RSAPublicKeySpec(publicKey.modulus, publicKey.publicExponent)
//            ),
//            keyFactory.generatePrivate(
//                RSAPrivateKeySpec(privateKey.modulus, privateKey.privateExponent)
//            )
//        )
    }

    // key length must be equal to 128, 192 or 256
    // API Level >=23: Android Keystore available with AES support. Generate a random AES key using into Android Keystore.
    // To encrypt to can use AES/CBC/PKCS7Padding algorithm. It requires also a random initialization vector (IV) to encrypt your data,
    // but it can be public.
    fun createAESKey(): Key {
        val keyGen = KeyGenerator.getInstance("AES")
        keyGen.init(KEY_LENGTH_AES, SecureRandom())
        return keyGen.generateKey()
    }
}
