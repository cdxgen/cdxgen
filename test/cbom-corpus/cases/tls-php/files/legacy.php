<?php
function legacy($host) {
  $ctx = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT, 'ciphers' => 'DES-CBC3-SHA']]);
  $ch = curl_init($host);
  curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_1);
  curl_setopt($ch, CURLOPT_SSL_EC_CURVES, 'X25519MLKEM768:X25519');
}
