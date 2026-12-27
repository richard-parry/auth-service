package com.common.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "common.auth")
public record CommonAuthProperties(
        String dataDir,
        CorsProperties cors,
        JwtProperties jwt,
        int bcryptStrength,
        RateLimitProperties rateLimit,
        BootstrapProperties bootstrap
) {
    public record CorsProperties(String allowedOrigins) {}

    public record JwtProperties(
            String issuer,
            long accessTokenTtlSeconds,
            long refreshTokenTtlSeconds,
            boolean ephemeralKeys,
            String privateKeyPath,
            String publicKeyPath
    ) {}

    public record RateLimitProperties(
            boolean enabled,
            int maxAttempts,
            long windowSeconds
    ) {}

    public record BootstrapProperties(
            boolean enabled,
            String adminUsername,
            String adminEmail,
            String adminPassword,
            String importerUsername,
            String importerPassword,
            String loaderUsername,
            String loaderPassword
    ) {}
}
