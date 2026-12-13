package com.demo.upimesh;

import com.demo.upimesh.core.Json;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Does what the Android app does: device key, signing and hybrid encryption. */
final class Phone {
    static final Base64.Encoder B64 = Base64.getEncoder();

    record Packet(String id, String hash, String ciphertext) {
        String json() {
            return Json.write(Map.of("packetId", id, "ciphertext", ciphertext, "ttl", 4, "createdAt", 1));
        }
    }

    final String vpa, deviceId = UUID.randomUUID().toString();
    final KeyPair keys;

    Phone(String vpa) throws Exception {
        this.vpa = vpa;
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        keys = g.generateKeyPair();
    }

    String registration(String code, String pin) {
        return Json.write(Map.of("vpa", vpa, "enrolmentCode", code, "pin", pin, "deviceId", deviceId,
                "publicKey", B64.encodeToString(keys.getPublic().getEncoded())));
    }

    String credentials(String pin) {
        return Json.write(Map.of("vpa", vpa, "deviceId", deviceId, "pin", pin));
    }

    String instruction(String receiver, String amount, String pin, long at) {
        return Json.write(Map.of("senderVpa", vpa, "receiverVpa", receiver, "amount", amount, "pin", pin,
                "nonce", UUID.randomUUID().toString(), "signedAt", at, "deviceId", deviceId));
    }

    Packet seal(String serverKey, String body) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(keys.getPrivate());
        s.update(body.getBytes(UTF_8));
        String envelope = Json.write(Map.of("body", B64.encodeToString(body.getBytes(UTF_8)),
                "signature", B64.encodeToString(s.sign())));
        PublicKey rsaKey = KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(serverKey)));
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey aesKey = kg.generateKey();
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(128, iv));
        byte[] sealed = aes.doFinal(envelope.getBytes(UTF_8));
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
        rsa.init(Cipher.ENCRYPT_MODE, rsaKey, new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        byte[] wrapped = rsa.doFinal(aesKey.getEncoded());
        return packet(ByteBuffer.allocate(268 + sealed.length).put(wrapped).put(iv).put(sealed).array());
    }

    static Packet packet(byte[] wire) throws Exception {
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(wire));
        return new Packet(hash.substring(0, 32), hash, B64.encodeToString(wire));
    }
}
