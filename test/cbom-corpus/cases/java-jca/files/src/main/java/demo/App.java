package demo;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.Mac;

public class App {
    static void rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        g.generateKeyPair();
    }

    static void mlDsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA-65");
        g.generateKeyPair();
    }

    static void use() throws Exception {
        MessageDigest.getInstance("SHA-256");
        Cipher.getInstance("AES/GCM/NoPadding");
        Signature.getInstance("SHA384withECDSA");
        Mac.getInstance("HmacSHA256");
    }

    public static void main(String[] args) throws Exception {
        // "DES" in this comment and in the message below is not a use.
        System.out.println("DES is not allowed");
        rsa();
        mlDsa();
        use();
    }
}
