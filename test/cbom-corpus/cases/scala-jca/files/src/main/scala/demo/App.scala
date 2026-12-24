package demo

import java.security.{KeyPairGenerator, MessageDigest, SecureRandom, Signature}
import java.security.spec.ECGenParameterSpec
import javax.crypto.{Cipher, Mac, SecretKeyFactory}
import javax.crypto.spec.{GCMParameterSpec, PBEKeySpec, SecretKeySpec}

object App:
  def main(args: Array[String]): Unit =
    val data = new Array[Byte](16)
    val key = new Array[Byte](32)
    new SecureRandom().nextBytes(key)

    val digest = MessageDigest.getInstance("SHA-256").digest(data)

    val mac = Mac.getInstance("HmacSHA384")
    mac.init(new SecretKeySpec(key, "HmacSHA384"))
    val tag = mac.doFinal(data)

    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, new Array[Byte](12)))
    val sealedText = cipher.doFinal(data)

    val rsa = KeyPairGenerator.getInstance("RSA")
    rsa.initialize(3072)
    val rsaKeys = rsa.generateKeyPair()

    val ec = KeyPairGenerator.getInstance("EC")
    ec.initialize(new ECGenParameterSpec("secp384r1"))
    val ecKeys = ec.generateKeyPair()

    val signer = Signature.getInstance("SHA384withECDSA")
    signer.initSign(ecKeys.getPrivate)
    signer.update(data)
    val signature = signer.sign()

    val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
    val derived = factory.generateSecret(new PBEKeySpec("passphrase".toCharArray, data, 600000, 256))

    // ML-KEM is in the JDK from release 24.
    val kem = KeyPairGenerator.getInstance("ML-KEM-768")
    val kemKeys = kem.generateKeyPair()

    println(digest.length + tag.length + sealedText.length + signature.length)
