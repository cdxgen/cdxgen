using System;
using System.Security.Cryptography;

namespace Corpus;

public static class Program
{
    public static void Main()
    {
        byte[] data = new byte[16];
        byte[] key = RandomNumberGenerator.GetBytes(32);

        byte[] digest = SHA256.HashData(data);
        byte[] tag = HMACSHA384.HashData(key, data);

        using var gcm = new AesGcm(key, 16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] sealedText = new byte[data.Length];
        byte[] gcmTag = new byte[16];
        gcm.Encrypt(nonce, data, sealedText, gcmTag);

        using var rsa = RSA.Create(3072);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        byte[] signature = ecdsa.SignData(data, HashAlgorithmName.SHA384);

        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(
            key, data, 600000, HashAlgorithmName.SHA512, 32);

        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

        Console.WriteLine(digest.Length + tag.Length + signature.Length + derived.Length);
    }
}
