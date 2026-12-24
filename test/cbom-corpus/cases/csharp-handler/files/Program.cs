using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Corpus;

public static class Program
{
    public static void Main(string[] args)
    {
        var app = WebApplication.CreateBuilder(args).Build();
        app.MapPost("/digest", Handlers.DigestUpload);
        app.Run();
    }
}

public static class Handlers
{
    public static async Task<IResult> DigestUpload(HttpRequest request)
    {
        using var body = new MemoryStream();
        await request.Body.CopyToAsync(body);
        return Results.Bytes(Fingerprint(body.ToArray()));
    }

    private static byte[] Fingerprint(byte[] payload)
    {
        return SHA512.HashData(payload);
    }
}
