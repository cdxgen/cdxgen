package demo;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/uploads")
public class UploadController {
  @PostMapping("/digest")
  public String digestUpload(@RequestBody String body) throws NoSuchAlgorithmException {
    return HexFormat.of().formatHex(fingerprint(body));
  }

  private byte[] fingerprint(String payload) throws NoSuchAlgorithmException {
    MessageDigest digest = MessageDigest.getInstance("SHA-512");
    digest.update(payload.getBytes(StandardCharsets.UTF_8));
    return digest.digest();
  }
}
