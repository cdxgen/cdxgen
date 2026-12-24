using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus;

// A local type with the name of a framework class. It makes no key.
public static class RSA
{
    public static int Create(int size) => size;
}

public static class Aes
{
    public static int Create() => 0;
}

public static class Program
{
    // MD5 as a cache key protects nothing, and it is still a use of MD5.
    private static string CacheKey(string url)
    {
        return Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(url)));
    }

    // Names in comments, such as SHA1.HashData or DES, are not uses.
    private static readonly string[] Supported = { "RSA-1024", "DES", "3DES" };

    public static void Main()
    {
        Console.WriteLine("TripleDES.Create() is not called here");
        Console.WriteLine(CacheKey("/a") + Supported.Length);
        Console.WriteLine(RSA.Create(1024) + Aes.Create());
    }
}
