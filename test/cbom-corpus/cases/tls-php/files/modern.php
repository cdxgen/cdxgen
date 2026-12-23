<?php
function modern($host) {
  $ch = curl_init($host);
  curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);
  curl_setopt($ch, CURLOPT_SSL_EC_CURVES, 'X25519MLKEM768');
}
