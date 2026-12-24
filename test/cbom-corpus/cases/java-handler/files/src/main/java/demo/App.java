package demo;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class App {
  public static void main(String[] args) throws IOException {
    HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
    server.createContext("/digest", App::digestUpload);
    server.start();
  }

  static void digestUpload(HttpExchange exchange) throws IOException {
    byte[] body = exchange.getRequestBody().readAllBytes();
    try {
      byte[] sum = fingerprint(body);
      exchange.sendResponseHeaders(200, sum.length);
      exchange.getResponseBody().write(sum);
    } catch (NoSuchAlgorithmException e) {
      exchange.sendResponseHeaders(500, -1);
    }
    exchange.close();
  }

  private static byte[] fingerprint(byte[] payload) throws NoSuchAlgorithmException {
    return MessageDigest.getInstance("SHA-512").digest(payload);
  }
}
