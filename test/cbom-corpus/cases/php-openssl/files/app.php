<?php

$data = 'message';
$key = random_bytes(32);

$digest = hash('sha256', $data);
$tag = hash_hmac('sha384', $data, $key);

$iv = random_bytes(12);
$sealed = openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $gcmTag);

$rsa = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_RSA,
    'private_key_bits' => 3072,
]);

$ec = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'secp384r1',
]);

openssl_sign($data, $signature, $ec, OPENSSL_ALGO_SHA384);

$derived = hash_pbkdf2('sha512', $key, random_bytes(16), 600000, 32, true);

echo strlen($digest . $tag . $sealed . $signature . $derived), PHP_EOL;
