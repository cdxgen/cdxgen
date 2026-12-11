// Generates the stateful hash-based and pre-hash certificate fixtures for
// issue 5040, and the GM/T ones for issue 5043, with Bouncy Castle,
// because OpenSSL issues none of these algorithms. Private keys are held
// in memory only and are never written. A certificate is written only
// after its signature verifies with the issuer's public key parsed back
// from the SubjectPublicKeyInfo encoding that the certificate carries.
//
// Issued certificates:
//   Self-signed roots, notBefore 2026-12-10, notAfter 2040-06-30:
//     hss-lms-root xmss-root xmssmt-root hashslhdsa-root hashmlddsa65-root
//     sm2-root sm3rsa-root ecdsa-p384-root (the classical control)
//   ML-DSA-65 leaves under each root, notAfter 2032-12-31:
//     hss-lms-mlddsa65-leaf xmss-mlddsa65-leaf xmssmt-mlddsa65-leaf
//     hashslhdsa-mlddsa65-leaf hashmlddsa65-mlddsa65-leaf
//     ecdsa-p384-mlddsa65-leaf (the control leaf)
//   Leaves keyed and signed with one scheme, notAfter 2032-12-31:
//     lms-lms-leaf xmss-xmss-leaf xmssmt-xmssmt-leaf sm2-leaf
//
// Usage: java -cp <bcprov-jdk18on:bcpkix-jdk18on:bcutil-jdk18on>:<classes> GenStatefulPqCerts <output-dir>
//
// Needs Bouncy Castle jdk18on 1.85 (bcprov, bcpkix, bcutil) and a JDK with
// javac. The stateful keys sign more than one certificate. That is a
// stateful key's normal operation as long as every signature uses the next
// unused one-time key, so write() checks the index each signature carries.
// The LMS key keeps its index in its own parameters, which the JCA signer
// advances in place; the XMSS and XMSS^MT keys advance through
// getUpdatedPrivateKey.
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pqc.crypto.lms.LMOtsParameters;
import org.bouncycastle.pqc.crypto.lms.LMSigParameters;
import org.bouncycastle.pqc.crypto.StateAwareMessageSigner;
import org.bouncycastle.pqc.crypto.xmss.XMSSKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator;
import org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyPairGenerator;
import org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters;
import org.bouncycastle.pqc.crypto.xmss.XMSSMTPublicKeyParameters;
import org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner;
import org.bouncycastle.pqc.crypto.xmss.XMSSParameters;
import org.bouncycastle.pqc.crypto.xmss.XMSSPublicKeyParameters;
import org.bouncycastle.pqc.crypto.xmss.XMSSSigner;
import org.bouncycastle.asn1.gm.GMObjectIdentifiers;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.jcajce.spec.LMSHSSKeyGenParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.util.encoders.Base64;

public class GenStatefulPqCerts {
  static final SecureRandom RND = new SecureRandom();
  static final Date NOT_BEFORE = Date.from(java.time.Instant.parse("2026-12-10T00:00:00Z"));
  static final Date CA_END = Date.from(java.time.Instant.parse("2040-06-30T23:59:59Z"));
  static final Date LEAF_END = Date.from(java.time.Instant.parse("2032-12-31T23:59:59Z"));

  // RFC 9802 sections 4.2 and 4.3: the XMSS and XMSS^MT algorithm
  // identifiers carry no parameters.
  static final String OID_XMSS = "1.3.6.1.5.5.7.6.34";
  static final String OID_XMSSMT = "1.3.6.1.5.5.7.6.35";

  /** One key pair: its public key as an SPKI, and how to sign and verify with it. */
  static final class Key {
    SubjectPublicKeyInfo spki;
    AlgorithmIdentifier sigAlg;
    String jcaSign; // JCA signature name, null for the lightweight XMSS API
    PrivateKey jcaPriv;
    // The JCA key algorithm, to parse the encoded public key back.
    String jcaKeyAlg;
    boolean mt;
    AsymmetricKeyParameter lightPriv;
    // RFC 9802 section 5: the key is the four-octet algorithm type, the
    // root and the public seed, of this many octets each.
    int n;
    // The parameter set of the lightweight public key built back from it.
    XMSSParameters xmssParams;
    XMSSMTParameters xmssmtParams;
    // A plain lightweight signer maker for algorithms no JCA provider
    // registers (SM3-with-RSA), whose signatures the same maker verifies.
    java.util.function.Function<AsymmetricKeyParameter, org.bouncycastle.crypto.Signer> lightSigner;
    // Where a stateful signature states the one-time index it used, and in
    // how many octets: after the HSS Nspk word for LMS (RFC 8554 section
    // 6.2), first for XMSS and XMSS^MT (RFC 8391 sections 4.1.8 and 4.2.3;
    // the XMSS^MT index is ceil(h / 8) octets, three for h = 20). Both are
    // zero for a stateless key.
    int otsIndexAt;
    int otsIndexBytes;
    // The signatures this key has made, which is the one-time index the
    // next one must carry.
    int signatures;

    ContentSigner signer() throws Exception {
      if (lightSigner != null) {
        return plainSigner(sigAlg, lightPriv, lightSigner);
      }
      if (jcaSign != null) {
        return new JcaContentSignerBuilder(jcaSign).setProvider("BC").build(jcaPriv);
      }
      final AlgorithmIdentifier alg = sigAlg;
      final Key self = this;
      return new ContentSigner() {
        final ByteArrayOutputStream buf = new ByteArrayOutputStream();

        public AlgorithmIdentifier getAlgorithmIdentifier() {
          return alg;
        }

        public OutputStream getOutputStream() {
          return buf;
        }

        public byte[] getSignature() {
          StateAwareMessageSigner s = self.mt ? new XMSSMTSigner() : new XMSSSigner();
          s.init(true, self.lightPriv);
          byte[] sig = s.generateSignature(buf.toByteArray());
          // The next one-time signature index: a stateful key never signs
          // twice with one leaf.
          self.lightPriv = s.getUpdatedPrivateKey();
          return sig;
        }
      };
    }

    // A verifier for the key as its SubjectPublicKeyInfo encoding carries
    // it. The encoding is parsed back into a key, so a layout no verifier
    // can read fails the generator instead of the consumers of the fixture.
    ContentVerifierProvider verifier(SubjectPublicKeyInfo encoded) throws Exception {
      if (lightSigner != null) {
        AsymmetricKeyParameter parsed = PublicKeyFactory.createKey(encoded);
        return plainVerifier(parsed, encoded, lightSigner);
      }
      if (jcaKeyAlg != null) {
        PublicKey parsed = KeyFactory.getInstance(jcaKeyAlg, "BC")
            .generatePublic(new X509EncodedKeySpec(encoded.getEncoded("DER")));
        return new JcaContentVerifierProviderBuilder().setProvider("BC").build(parsed);
      }
      final Key self = this;
      return new ContentVerifierProvider() {
        public boolean hasAssociatedCertificate() {
          return false;
        }

        public X509CertificateHolder getAssociatedCertificate() {
          return null;
        }

        public ContentVerifier get(SubjectPublicKeyInfo key) throws OperatorCreationException {
          // RFC 9802 section 5, over the RFC 8391 public key: the algorithm
          // type, XMSS_SHA2_10_256 or XMSSMT_SHA2_20/2_256, then the root
          // and the public seed.
          byte[] raw = key.getPublicKeyData().getOctets();
          if (raw.length != 4 + 2 * self.n || raw[0] != 0 || raw[1] != 0 || raw[2] != 0 || raw[3] != 1) {
            throw new IllegalArgumentException("not an XMSS or XMSS^MT public key of algorithm type 1");
          }
          final AsymmetricKeyParameter publicKey =
              self.mt
                  ? new XMSSMTPublicKeyParameters.Builder(self.xmssmtParams)
                      .withRoot(Arrays.copyOfRange(raw, 4, 4 + self.n))
                      .withPublicSeed(Arrays.copyOfRange(raw, 4 + self.n, raw.length))
                      .build()
                  : new XMSSPublicKeyParameters.Builder(self.xmssParams)
                      .withRoot(Arrays.copyOfRange(raw, 4, 4 + self.n))
                      .withPublicSeed(Arrays.copyOfRange(raw, 4 + self.n, raw.length))
                      .build();
          final AlgorithmIdentifier alg = new AlgorithmIdentifier(key.getAlgorithm().getAlgorithm());
          return new ContentVerifier() {
            final ByteArrayOutputStream buf = new ByteArrayOutputStream();

            public AlgorithmIdentifier getAlgorithmIdentifier() {
              return alg;
            }

            public OutputStream getOutputStream() {
              return buf;
            }

            public boolean verify(byte[] signature) {
              StateAwareMessageSigner s = self.mt ? new XMSSMTSigner() : new XMSSSigner();
              s.init(false, publicKey);
              return s.verifySignature(buf.toByteArray(), signature);
            }
          };
        }

        public ContentVerifier get(AlgorithmIdentifier alg) throws OperatorCreationException {
          return get(new SubjectPublicKeyInfo(alg, self.spki.getPublicKeyData()));
        }
      };
    }
  }

  static final Map<String, Key> KEYS = new LinkedHashMap<>();

  // ContentSigner and ContentVerifierProvider over a plain lightweight
  // Signer, for algorithms no JCA provider registers. The verifier parses
  // no encoding back: the caller built the key parameter itself.
  static ContentSigner plainSigner(
      AlgorithmIdentifier alg,
      AsymmetricKeyParameter key,
      java.util.function.Function<AsymmetricKeyParameter, org.bouncycastle.crypto.Signer> maker) {
    return new ContentSigner() {
      final ByteArrayOutputStream buf = new ByteArrayOutputStream();

      public AlgorithmIdentifier getAlgorithmIdentifier() {
        return alg;
      }

      public OutputStream getOutputStream() {
        return buf;
      }

      public byte[] getSignature() {
        org.bouncycastle.crypto.Signer s = maker.apply(key);
        s.init(true, key);
        byte[] data = buf.toByteArray();
        s.update(data, 0, data.length);
        try {
          return s.generateSignature();
        } catch (org.bouncycastle.crypto.CryptoException e) {
          throw new IllegalStateException(e);
        }
      }
    };
  }

  static ContentVerifierProvider plainVerifier(
      AsymmetricKeyParameter pub,
      SubjectPublicKeyInfo spki,
      java.util.function.Function<AsymmetricKeyParameter, org.bouncycastle.crypto.Signer> maker) {
    return new ContentVerifierProvider() {
      public boolean hasAssociatedCertificate() {
        return false;
      }

      public X509CertificateHolder getAssociatedCertificate() {
        return null;
      }

      public ContentVerifier get(SubjectPublicKeyInfo key) {
        return new ContentVerifier() {
          final ByteArrayOutputStream buf = new ByteArrayOutputStream();

          public AlgorithmIdentifier getAlgorithmIdentifier() {
            return new AlgorithmIdentifier(key.getAlgorithm().getAlgorithm());
          }

          public OutputStream getOutputStream() {
            return buf;
          }

          public boolean verify(byte[] signature) {
            org.bouncycastle.crypto.Signer s = maker.apply(pub);
            s.init(false, pub);
            byte[] data = buf.toByteArray();
            s.update(data, 0, data.length);
            return s.verifySignature(signature);
          }
        };
      }

      public ContentVerifier get(AlgorithmIdentifier alg) {
        return get(new SubjectPublicKeyInfo(alg, spki.getPublicKeyData()));
      }
    };
  }

  static Key jca(String gen, AlgorithmParameterSpec spec, String sign) throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance(gen, "BC");
    if (spec != null) {
      kpg.initialize(spec, RND);
    }
    KeyPair kp = kpg.generateKeyPair();
    Key k = new Key();
    k.jcaPriv = kp.getPrivate();
    k.jcaKeyAlg = gen;
    k.jcaSign = sign;
    k.spki = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
    k.sigAlg = new JcaContentSignerBuilder(sign).setProvider("BC").build(k.jcaPriv).getAlgorithmIdentifier();
    return k;
  }

  // XMSS and XMSS^MT through the lightweight API. RFC 9802 section 5: the
  // subjectPublicKey BIT STRING holds the RFC 8391 public key with its
  // four-octet OID replaced by the four-octet algorithm type.
  static Key xmss(boolean mt) throws Exception {
    Key k = new Key();
    k.mt = mt;
    byte[] type;
    byte[] root;
    byte[] seed;
    if (!mt) {
      // XMSS_SHA2_10_256: algorithm type 1 (RFC 8391 section 5.1)
      XMSSParameters p = new XMSSParameters(10, new SHA256Digest());
      XMSSKeyPairGenerator g = new XMSSKeyPairGenerator();
      g.init(new XMSSKeyGenerationParameters(p, RND));
      AsymmetricCipherKeyPair kp = g.generateKeyPair();
      XMSSPublicKeyParameters pub = (XMSSPublicKeyParameters) kp.getPublic();
      type = new byte[] {0, 0, 0, 1};
      root = pub.getRoot();
      seed = pub.getPublicSeed();
      k.lightPriv = kp.getPrivate();
      k.xmssParams = p;
      k.sigAlg = new AlgorithmIdentifier(new ASN1ObjectIdentifier(OID_XMSS));
    } else {
      // XMSSMT_SHA2_20/2_256: algorithm type 1 (RFC 8391 section 5.4)
      XMSSMTParameters p = new XMSSMTParameters(20, 2, new SHA256Digest());
      XMSSMTKeyPairGenerator g = new XMSSMTKeyPairGenerator();
      g.init(new XMSSMTKeyGenerationParameters(p, RND));
      AsymmetricCipherKeyPair kp = g.generateKeyPair();
      XMSSMTPublicKeyParameters pub = (XMSSMTPublicKeyParameters) kp.getPublic();
      type = new byte[] {0, 0, 0, 1};
      root = pub.getRoot();
      seed = pub.getPublicSeed();
      k.lightPriv = kp.getPrivate();
      k.xmssmtParams = p;
      k.sigAlg = new AlgorithmIdentifier(new ASN1ObjectIdentifier(OID_XMSSMT));
    }
    byte[] raw = new byte[type.length + root.length + seed.length];
    System.arraycopy(type, 0, raw, 0, type.length);
    System.arraycopy(root, 0, raw, type.length, root.length);
    System.arraycopy(seed, 0, raw, type.length + root.length, seed.length);
    k.spki = new SubjectPublicKeyInfo(
        new AlgorithmIdentifier(k.sigAlg.getAlgorithm()), new DERBitString(raw));
    k.n = root.length;
    k.otsIndexAt = 0;
    k.otsIndexBytes = mt ? 3 : 4;
    return k;
  }

  static Key key(String alg) throws Exception {
    // One key pair per algorithm. A stateful private key advances its
    // one-time signature index on every signature, which is its normal
    // operation.
    if (KEYS.containsKey(alg)) {
      return KEYS.get(alg);
    }
    Key k;
    switch (alg) {
      case "LMS":
        // lms_sha256_n32_h5 with lmots_sha256_n32_w8, the SP 800-208 shapes
        // (RFC 8554).
        k = jca(
            "LMS",
            new LMSHSSKeyGenParameterSpec(
                new LMSKeyGenParameterSpec(
                    LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8)),
            "LMS");
        k.otsIndexAt = 4;
        k.otsIndexBytes = 4;
        break;
      case "XMSS":
        k = xmss(false);
        break;
      case "XMSSMT":
        k = xmss(true);
        break;
      case "HASH-ML-DSA":
        k = jca("HASH-ML-DSA", MLDSAParameterSpec.ml_dsa_65_with_sha512, "HASH-ML-DSA");
        break;
      case "ML-DSA":
        k = jca("ML-DSA", MLDSAParameterSpec.ml_dsa_65, "ML-DSA");
        break;
      case "HASH-SLH-DSA":
        k = jca("HASH-SLH-DSA", SLHDSAParameterSpec.slh_dsa_sha2_128s_with_sha256, "HASH-SLH-DSA");
        break;
      case "SM2":
        // GB/T 32918: an sm2p256v1 key signed under the default
        // distinguishing ID. SM3withSM2 is BC's JCA spelling; the
        // AlgorithmIdentifier carries sm2sign-with-sm3
        // (1.2.156.10197.1.501).
        k = jca("EC", new ECGenParameterSpec("sm2p256v1"), "SM3withSM2");
        break;
      case "SM3-RSA": {
        // GM/T 0006: SM3withRSA over an RSA-2048 key. No JCA provider
        // registers the name, so the key comes from the JCA factory and
        // the signature from RSADigestSigner with the SM3 OID
        // (1.2.156.10197.1.401).
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
        kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4), RND);
        KeyPair kp = kpg.generateKeyPair();
        k = new Key();
        k.jcaPriv = kp.getPrivate();
        k.lightPriv = PrivateKeyFactory.createKey(
            PrivateKeyInfo.getInstance(k.jcaPriv.getEncoded()));
        k.spki = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
        k.sigAlg = new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.156.10197.1.504"));
        k.lightSigner = keyParam -> new RSADigestSigner(new SM3Digest(), GMObjectIdentifiers.sm3);
        break;
      }
      case "EC-P384":
        k = jca("EC", new ECGenParameterSpec("secp384r1"), "SHA384WITHECDSA");
        break;
      default:
        throw new IllegalArgumentException("unknown algorithm: " + alg);
    }
    KEYS.put(alg, k);
    return k;
  }

  static X509CertificateHolder build(
      String cn, Key subject, Key issuer, X500Name issuerName, Date end, boolean ca)
      throws Exception {
    X500Name subjectName = new X500Name("O=cdxgen fixtures,CN=" + cn);
    BigInteger serial = new BigInteger(63, RND).add(BigInteger.ONE);
    // RFC 9802 section 6 and RFC 9881/9909 key usage: a CA signs certificates
    // and CRLs, an end entity signs data, and nothing else is asserted.
    X509v3CertificateBuilder b =
        new X509v3CertificateBuilder(
            issuerName, serial, NOT_BEFORE, end, subjectName, subject.spki);
    b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
    b.addExtension(
        Extension.keyUsage,
        true,
        new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
    // RFC 5280 section 4.2.1.2 method 1: the hash of the subjectPublicKey bits.
    b.addExtension(
        Extension.subjectKeyIdentifier, false, new SubjectKeyIdentifier(keyId(subject.spki)));
    if (!ca) {
      b.addExtension(
          Extension.authorityKeyIdentifier,
          false,
          new AuthorityKeyIdentifier(keyId(issuer.spki), null, null));
      b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
    }
    return b.build(issuer.signer());
  }

  static byte[] keyId(SubjectPublicKeyInfo spki) throws Exception {
    return MessageDigest.getInstance("SHA-1").digest(spki.getPublicKeyData().getBytes());
  }

  static void write(Path dir, String name, X509CertificateHolder h, Key issuer) throws Exception {
    // A stateful signature must carry the next unused one-time index: the
    // same index twice would mean that one one-time key signed two messages.
    int oneTimeIndex = -1;
    if (issuer.otsIndexBytes > 0) {
      byte[] signature = h.toASN1Structure().getSignature().getOctets();
      oneTimeIndex = 0;
      for (int i = 0; i < issuer.otsIndexBytes; i++) {
        oneTimeIndex = (oneTimeIndex << 8) | (signature[issuer.otsIndexAt + i] & 0xff);
      }
      if (oneTimeIndex != issuer.signatures) {
        throw new IllegalStateException(
            name + ": the signature carries one-time index " + oneTimeIndex + ", expected " + issuer.signatures);
      }
    }
    issuer.signatures += 1;
    // The fixture is written only if the signature verifies with the
    // issuer's public key as its SubjectPublicKeyInfo encoding carries it.
    boolean ok = h.isSignatureValid(issuer.verifier(issuer.spki));
    System.out.println(
        name
            + " sigAlg=" + h.getSignatureAlgorithm().getAlgorithm()
            + " spki=" + h.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm()
            + " oneTimeIndex=" + oneTimeIndex
            + " verifies=" + ok);
    if (!ok) {
      throw new IllegalStateException("signature does not verify: " + name);
    }
    StringBuilder pem = new StringBuilder("-----BEGIN CERTIFICATE-----\n");
    String b64 = Base64.toBase64String(h.getEncoded());
    for (int i = 0; i < b64.length(); i += 64) {
      pem.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
    }
    pem.append("-----END CERTIFICATE-----\n");
    Files.write(dir.resolve(name + ".pem"), pem.toString().getBytes("US-ASCII"));
  }

  public static void main(String[] args) throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    Path dir = Paths.get(args[0]);
    Files.createDirectories(dir);

    // Self-signed roots, valid past both the 2030 and the 2035 cutoff. The
    // ECDSA P-384 root is the classical control the rules must keep
    // reporting.
    String[][] roots = {
      {"hss-lms-root", "LMS"},
      {"xmss-root", "XMSS"},
      {"xmssmt-root", "XMSSMT"},
      {"hashslhdsa-root", "HASH-SLH-DSA"},
      {"hashmldsa65-root", "HASH-ML-DSA"},
      {"sm2-root", "SM2"},
      {"sm3rsa-root", "SM3-RSA"},
      {"ecdsa-p384-root", "EC-P384"},
    };
    Map<String, Key> issued = new LinkedHashMap<>();
    for (String[] r : roots) {
      Key k = key(r[1]);
      X500Name name = new X500Name("O=cdxgen fixtures,CN=" + r[0]);
      X509CertificateHolder h = build(r[0], k, k, name, CA_END, true);
      write(dir, r[0], h, k);
      issued.put(r[0], k);
    }
    // Leaves: issuer root, subject key algorithm, file name. The issuer's
    // own signature algorithm signs each leaf, so every ML-DSA-65 leaf here
    // is certified by its root's scheme and the last three leaves are keyed
    // and signed with the root's scheme too.
    String[][] leaves = {
      {"hss-lms-root", "ML-DSA", "hss-lms-mldsa65-leaf"},
      {"xmss-root", "ML-DSA", "xmss-mldsa65-leaf"},
      {"xmssmt-root", "ML-DSA", "xmssmt-mldsa65-leaf"},
      {"hashslhdsa-root", "ML-DSA", "hashslhdsa-mldsa65-leaf"},
      {"hashmldsa65-root", "ML-DSA", "hashmldsa65-mldsa65-leaf"},
      {"ecdsa-p384-root", "ML-DSA", "ecdsa-p384-mldsa65-leaf"},
      {"hss-lms-root", "LMS", "lms-lms-leaf"},
      {"xmss-root", "XMSS", "xmss-xmss-leaf"},
      {"xmssmt-root", "XMSSMT", "xmssmt-xmssmt-leaf"},
      {"sm2-root", "SM2", "sm2-leaf"},
    };
    for (String[] l : leaves) {
      Key issuer = issued.get(l[0]);
      Key subject = key(l[1]);
      X500Name issuerName = new X500Name("O=cdxgen fixtures,CN=" + l[0]);
      X509CertificateHolder h = build(l[2], subject, issuer, issuerName, LEAF_END, false);
      write(dir, l[2], h, issuer);
    }
  }
}
