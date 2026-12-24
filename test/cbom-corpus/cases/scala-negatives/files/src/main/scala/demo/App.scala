package demo

import java.security.MessageDigest as Jca

// An object of this program with the name of a JDK class. It computes nothing.
object KeyPairGenerator:
  def getInstance(name: String): String = name

object App:
  // MD5 as a cache key protects nothing, and it is still a use of MD5.
  def cacheKey(url: String): Array[Byte] =
    Jca.getInstance("MD5").digest(url.getBytes("UTF-8"))

  // Names in comments, such as getInstance("SHA-1") or DES, are not uses.
  val supported: List[String] = List("RSA-1024", "DESede/CBC/PKCS5Padding", "SHA-1")
  val note = "Cipher.getInstance(\"RC4\") is not allowed"

  def main(args: Array[String]): Unit =
    println(cacheKey("/a").length + supported.size + note.length)
    println(KeyPairGenerator.getInstance("RSA"))
