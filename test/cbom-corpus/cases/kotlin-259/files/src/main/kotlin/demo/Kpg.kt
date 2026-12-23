package demo

import java.security.KeyPairGenerator
import java.security.MessageDigest
import javax.crypto.KeyAgreement
import javax.crypto.KEM

fun rsa(): KeyPairGenerator {
    val g = KeyPairGenerator.getInstance("RSA")
    g.initialize(1024)
    return g
}

fun md5(): MessageDigest = MessageDigest.getInstance("MD5")

fun xdh(): KeyAgreement = KeyAgreement.getInstance("X25519")

fun ecdh(): KeyAgreement = KeyAgreement.getInstance("ECDH")

fun mlkemGen(): KeyPairGenerator = KeyPairGenerator.getInstance("ML-KEM-768")

fun mlkem(): KEM = KEM.getInstance("ML-KEM")

fun main() { rsa(); md5(); xdh(); ecdh(); mlkemGen(); mlkem() }
