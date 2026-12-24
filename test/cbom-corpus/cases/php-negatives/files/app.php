<?php

// A function of this program with the name of an openssl one. It encrypts nothing.
function openssl_seal_local(string $data, string $method): string
{
    return $method . ':' . $data;
}

class Vault
{
    public function hash(string $method, string $data): string
    {
        return $data;
    }
}

// MD5 as a cache key protects nothing, and it is still a use of MD5.
function cache_key(string $url): string
{
    return md5($url);
}

// Names in comments, such as sha1($data) or RSA-1024, are not uses.
$supported = ['RSA-1024', 'des-ede3-cbc', 'sha1'];
$note = "openssl_encrypt(\$data, 'rc4', \$key) is not allowed";

echo cache_key('/a'), PHP_EOL;
echo openssl_seal_local('x', 'aes-128-cbc'), PHP_EOL;
echo (new Vault())->hash('sha1', 'x'), count($supported), $note, PHP_EOL;
