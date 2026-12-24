package demo

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.security.MessageDigest

private fun fingerprint(payload: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-512").digest(payload)

fun digestUpload(exchange: HttpExchange) {
    val sum = fingerprint(exchange.requestBody.readBytes())
    exchange.sendResponseHeaders(200, sum.size.toLong())
    exchange.responseBody.write(sum)
    exchange.close()
}

fun main() {
    val server = HttpServer.create(InetSocketAddress(8080), 0)
    server.createContext("/digest", ::digestUpload)
    server.start()
}
