package demo

import java.security.MessageDigest
import javax.crypto.Cipher

// A registry of our own with the same method name as the JCA classes.
object Registry {
    fun getInstance(name: String): String = name
}

// "DES" is only a word here.
val words = listOf("DES", "RSA")

fun lookup(): String = Registry.getInstance("Blowfish")

fun digest(): MessageDigest = MessageDigest.getInstance("SHA-256")

fun cipher(transformation: String): Cipher = Cipher.getInstance(transformation)

fun gcm(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")

fun main() { lookup(); digest(); gcm() }
