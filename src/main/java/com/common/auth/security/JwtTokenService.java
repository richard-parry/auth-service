package com.common.auth.security;

import com.common.auth.config.CommonAuthProperties;
import com.common.auth.domain.UserAccount;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class JwtTokenService {

    private final RsaKeyManager keyManager;
    private final String issuer;
    private final long accessTokenTtlSeconds;

    public JwtTokenService(RsaKeyManager keyManager, CommonAuthProperties properties) {
        this.keyManager = keyManager;
        this.issuer = properties.jwt().issuer();
        this.accessTokenTtlSeconds = Math.max(60L, properties.jwt().accessTokenTtlSeconds());
    }

    public String getIssuer() {
        return issuer;
    }

    public long getAccessTokenTtlSeconds() {
        return accessTokenTtlSeconds;
    }

    public String generateAccessToken(UserAccount user) {
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(accessTokenTtlSeconds);
        String jti = UUID.randomUUID().toString();

        var builder = Jwts.builder()
                .header().keyId(keyManager.getKeyId()).and()
                .issuer(issuer)
                .subject(user.getId())
                .id(jti)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiresAt))
                .claim("username", user.getUsername())
                .claim("roles", user.getRoleList());

        if (user.getEmail() != null && !user.getEmail().isBlank()) {
            builder.claim("email", user.getEmail());
        }

        return builder.signWith(keyManager.getPrivateKey(), Jwts.SIG.RS256).compact();
    }

    public Optional<ParsedToken> parseAndVerify(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        try {
            Jws<Claims> jws = Jwts.parser()
                    .verifyWith(keyManager.getPublicKey())
                    .requireIssuer(issuer)
                    .build()
                    .parseSignedClaims(token);

            Claims claims = jws.getPayload();
            String sub = claims.getSubject();
            String jti = claims.getId();
            String username = claims.get("username", String.class);
            Date exp = claims.getExpiration();
            if (sub == null || sub.isBlank() || jti == null || jti.isBlank() || username == null || exp == null) {
                return Optional.empty();
            }
            String email = claims.get("email", String.class);
            @SuppressWarnings("unchecked")
            List<String> rawRoles = claims.get("roles", List.class);
            List<String> roles = rawRoles == null ? List.of("USER") : rawRoles.stream().map(String::valueOf).toList();
            return Optional.of(new ParsedToken(
                    sub,
                    username,
                    email,
                    roles,
                    jti,
                    claims.getIssuer(),
                    exp.toInstant()
            ));
        } catch (JwtException | IllegalArgumentException ex) {
            return Optional.empty();
        }
    }

    public record ParsedToken(
            String subject,
            String username,
            String email,
            List<String> roles,
            String jti,
            String issuer,
            Instant expiresAt
    ) {}
}
