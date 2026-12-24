package demo

import java.security.MessageDigest
import javax.crypto.Mac

private const val DIGEST = "SHA-384"

fun literalDigest(data: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(data)

fun constantDigest(data: ByteArray): ByteArray =
    MessageDigest.getInstance(DIGEST).digest(data)

fun configuredDigest(data: ByteArray): ByteArray {
    val name = System.getProperty("app.digest", "SHA-1")
    return MessageDigest.getInstance(name).digest(data)
}

private fun parameterDigest(algorithm: String, data: ByteArray): ByteArray =
    MessageDigest.getInstance(algorithm).digest(data)

fun conditionalMac(large: Boolean): Mac {
    val name = if (large) "HmacSHA512" else "HmacSHA256"
    return Mac.getInstance(name)
}

fun main() {
    parameterDigest("SHA-512", ByteArray(0))
}
