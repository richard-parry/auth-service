package com.common.auth.security;

import com.common.auth.config.CommonAuthProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
public class RsaKeyManager {

    private static final Logger log = LoggerFactory.getLogger(RsaKeyManager.class);
    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Encoder B64_MIME = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII));

    private final PrivateKey privateKey;
    private final RSAPublicKey publicKey;
    private final String keyId;
    private final Map<String, Object> jwkSet;

    public RsaKeyManager(CommonAuthProperties properties) {
        KeyPair pair = loadOrGenerate(properties);
        this.privateKey = pair.getPrivate();
        this.publicKey = (RSAPublicKey) pair.getPublic();
        this.keyId = computeKeyId(this.publicKey);
        this.jwkSet = buildJwkSet(this.publicKey, this.keyId);
        log.info("Initialized RSA-2048 signing key with kid={}", this.keyId);
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public String getKeyId() {
        return keyId;
    }

    public Map<String, Object> getJwkSet() {
        return jwkSet;
    }

    private KeyPair loadOrGenerate(CommonAuthProperties properties) {
        if (properties.jwt().ephemeralKeys()) {
            log.info("Using ephemeral in-memory RSA-2048 key pair");
            return generateKeyPair();
        }

        Path privatePath = resolvePath(properties.jwt().privateKeyPath(), properties.dataDir(), "jwt-private.pem");
        Path publicPath = resolvePath(properties.jwt().publicKeyPath(), properties.dataDir(), "jwt-public.pem");

        if (Files.exists(privatePath) && Files.exists(publicPath)) {
            try {
                PrivateKey priv = readPrivateKey(privatePath);
                PublicKey pub = readPublicKey(publicPath);
                log.info("Loaded persisted RSA key pair from {} and {}", privatePath, publicPath);
                return new KeyPair(pub, priv);
            } catch (IOException | GeneralSecurityException ex) {
                throw new IllegalStateException("Failed to load RSA key pair from disk", ex);
            }
        }

        KeyPair pair = generateKeyPair();
        try {
            if (privatePath.getParent() != null) {
                Files.createDirectories(privatePath.getParent());
            }
            if (publicPath.getParent() != null) {
                Files.createDirectories(publicPath.getParent());
            }
            writePem(privatePath, "PRIVATE KEY", pair.getPrivate().getEncoded());
            writePem(publicPath, "PUBLIC KEY", pair.getPublic().getEncoded());
            log.info("Generated and persisted new RSA-2048 key pair to {} and {}", privatePath, publicPath);
        } catch (IOException ex) {
            log.warn("Could not persist RSA key pair to disk ({}); continuing with in-memory key", ex.getMessage());
        }
        return pair;
    }

    private static Path resolvePath(String override, String dataDir, String defaultFile) {
        if (override != null && !override.isBlank()) {
            return Path.of(override.trim());
        }
        String base = (dataDir == null || dataDir.isBlank()) ? "./data" : dataDir.trim();
        return Path.of(base, defaultFile);
    }

    private static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("RSA key generation failed", ex);
        }
    }

    private static PrivateKey readPrivateKey(Path path) throws IOException, GeneralSecurityException {
        byte[] der = readPem(path, "PRIVATE KEY");
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static PublicKey readPublicKey(Path path) throws IOException, GeneralSecurityException {
        byte[] der = readPem(path, "PUBLIC KEY");
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private static byte[] readPem(Path path, String type) throws IOException {
        String content = Files.readString(path, StandardCharsets.US_ASCII)
                .replace("-----BEGIN " + type + "-----", "")
                .replace("-----END " + type + "-----", "")
                .replaceAll("\\s+", "");
        return Base64.getDecoder().decode(content);
    }

    private static void writePem(Path path, String type, byte[] der) throws IOException {
        String body = B64_MIME.encodeToString(der);
        String pem = "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n";
        Files.writeString(path, pem, StandardCharsets.US_ASCII);
    }

    private static String computeKeyId(RSAPublicKey key) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(key.getEncoded());
            return B64_URL.encodeToString(hash).substring(0, 16);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to compute RSA key id", ex);
        }
    }

    private static Map<String, Object> buildJwkSet(RSAPublicKey key, String kid) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("use", "sig");
        jwk.put("alg", "RS256");
        jwk.put("kid", kid);
        jwk.put("n", toBase64UrlUnsigned(key.getModulus()));
        jwk.put("e", toBase64UrlUnsigned(key.getPublicExponent()));
        return Map.of("keys", List.of(jwk));
    }

    private static String toBase64UrlUnsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            byte[] trimmed = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, trimmed, 0, trimmed.length);
            bytes = trimmed;
        }
        return B64_URL.encodeToString(bytes);
    }
}
