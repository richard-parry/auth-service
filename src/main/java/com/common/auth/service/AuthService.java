package com.common.auth.service;

import com.common.auth.config.CommonAuthProperties;
import com.common.auth.domain.RefreshToken;
import com.common.auth.domain.RevokedAccessToken;
import com.common.auth.domain.UserAccount;
import com.common.auth.dto.AuthDtos.IntrospectResponse;
import com.common.auth.dto.AuthDtos.LoginRequest;
import com.common.auth.dto.AuthDtos.RegisterRequest;
import com.common.auth.dto.AuthDtos.SsoCodeResponse;
import com.common.auth.dto.AuthDtos.TokenResponse;
import com.common.auth.dto.AuthDtos.UserResponse;
import com.common.auth.exception.AuthException;
import com.common.auth.repository.RefreshTokenRepository;
import com.common.auth.repository.RevokedAccessTokenRepository;
import com.common.auth.repository.UserAccountRepository;
import com.common.auth.security.JwtTokenService;
import com.common.auth.security.JwtTokenService.ParsedToken;
import com.common.auth.security.LoginRateLimiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final String BEARER_PREFIX = "Bearer ";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();

    private final UserAccountRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RevokedAccessTokenRepository revokedAccessTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenService jwtTokenService;
    private final LoginRateLimiter loginRateLimiter;
    private final long refreshTokenTtlSeconds;
    private final String dummyPasswordHash;
    private final ConcurrentHashMap<String, SsoCodeEntry> ssoCodes = new ConcurrentHashMap<>();
    private static final long SSO_CODE_TTL_SECONDS = 60L;

    public AuthService(
            UserAccountRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            RevokedAccessTokenRepository revokedAccessTokenRepository,
            PasswordEncoder passwordEncoder,
            JwtTokenService jwtTokenService,
            LoginRateLimiter loginRateLimiter,
            CommonAuthProperties properties
    ) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.revokedAccessTokenRepository = revokedAccessTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtTokenService = jwtTokenService;
        this.loginRateLimiter = loginRateLimiter;
        this.refreshTokenTtlSeconds = Math.max(300L, properties.jwt().refreshTokenTtlSeconds());
        this.dummyPasswordHash = passwordEncoder.encode("timing-mitigation-dummy-secret-" + UUID.randomUUID());
    }

    @Transactional
    public TokenResponse register(RegisterRequest request) {
        String username = request.username().trim();
        String usernameNormalized = normalize(username);
        if (userRepository.existsByUsernameNormalized(usernameNormalized)) {
            throw new AuthException(HttpStatus.CONFLICT, "DUPLICATE_USERNAME", "Username is already taken");
        }

        String email = (request.email() == null || request.email().isBlank()) ? null : request.email().trim();
        String emailNormalized = email == null ? null : normalize(email);
        if (emailNormalized != null && userRepository.existsByEmailNormalized(emailNormalized)) {
            throw new AuthException(HttpStatus.CONFLICT, "DUPLICATE_EMAIL", "Email is already registered");
        }

        UserAccount user = new UserAccount(
                UUID.randomUUID().toString(),
                username,
                usernameNormalized,
                email,
                emailNormalized,
                passwordEncoder.encode(request.password()),
                "USER",
                true,
                Instant.now()
        );
        user = userRepository.save(user);
        return issueTokenPair(user, UUID.randomUUID().toString());
    }

    @Transactional
    public TokenResponse login(LoginRequest request, String clientIp) {
        String identifier = request.username().trim();
        String normalized = normalize(identifier);

        if (!loginRateLimiter.tryAcquire(clientIp, normalized)) {
            throw new AuthException(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED",
                    "Too many login attempts. Please try again later.");
        }

        Optional<UserAccount> userOpt = identifier.contains("@")
                ? userRepository.findByEmailNormalized(normalized)
                : userRepository.findByUsernameNormalized(normalized);

        if (userOpt.isEmpty()) {
            // Mitigate timing-based username enumeration
            passwordEncoder.matches(request.password(), dummyPasswordHash);
            throw new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid username or password");
        }

        UserAccount user = userOpt.get();
        if (!user.isEnabled() || !passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid username or password");
        }

        loginRateLimiter.reset(clientIp, normalized);
        user.setLastLoginAt(Instant.now());
        userRepository.save(user);
        return issueTokenPair(user, UUID.randomUUID().toString());
    }

    @Transactional(noRollbackFor = AuthException.class)
    public TokenResponse refresh(String rawRefreshToken) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_REFRESH_TOKEN", "Invalid refresh token");
        }
        String hash = sha256Hex(rawRefreshToken.trim());
        RefreshToken existing = refreshTokenRepository.findByTokenHash(hash)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_REFRESH_TOKEN", "Invalid refresh token"));

        if (existing.isRevoked()) {
            // Reuse detection: revoke the entire token family immediately
            int revokedCount = refreshTokenRepository.revokeFamily(existing.getFamilyId());
            log.warn("Refresh token reuse detected for userId={} familyId={}; revoked {} token(s)",
                    existing.getUserId(), existing.getFamilyId(), revokedCount);
            throw new AuthException(HttpStatus.UNAUTHORIZED, "REFRESH_TOKEN_REUSED",
                    "Refresh token has already been used; session family revoked");
        }

        Instant now = Instant.now();
        if (existing.getExpiresAt().isBefore(now)) {
            existing.revoke(null);
            refreshTokenRepository.save(existing);
            throw new AuthException(HttpStatus.UNAUTHORIZED, "REFRESH_TOKEN_EXPIRED", "Refresh token has expired");
        }

        UserAccount user = userRepository.findById(existing.getUserId())
                .filter(UserAccount::isEnabled)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "USER_DISABLED", "Account is unavailable"));

        String newTokenId = UUID.randomUUID().toString();
        String newRawRefresh = generateOpaqueToken();
        RefreshToken replacement = new RefreshToken(
                newTokenId,
                user.getId(),
                existing.getFamilyId(),
                sha256Hex(newRawRefresh),
                now.plusSeconds(refreshTokenTtlSeconds),
                now
        );
        existing.revoke(newTokenId);
        refreshTokenRepository.save(existing);
        refreshTokenRepository.save(replacement);

        String accessToken = jwtTokenService.generateAccessToken(user);
        return new TokenResponse(
                accessToken,
                newRawRefresh,
                "Bearer",
                jwtTokenService.getAccessTokenTtlSeconds(),
                toUserResponse(user)
        );
    }

    @Transactional
    public void logout(String authorizationHeader, String rawRefreshToken) {
        Instant now = Instant.now();
        String accessToken = extractBearerToken(authorizationHeader);
        if (accessToken != null) {
            jwtTokenService.parseAndVerify(accessToken).ifPresent(parsed -> {
                if (!revokedAccessTokenRepository.existsById(parsed.jti())) {
                    revokedAccessTokenRepository.save(new RevokedAccessToken(parsed.jti(), parsed.expiresAt(), now));
                }
            });
        }

        if (rawRefreshToken != null && !rawRefreshToken.isBlank()) {
            String hash = sha256Hex(rawRefreshToken.trim());
            refreshTokenRepository.findByTokenHash(hash).ifPresent(token ->
                    refreshTokenRepository.revokeFamily(token.getFamilyId()));
        }

        // Opportunistic cleanup of expired revocation/refresh records
        revokedAccessTokenRepository.deleteExpired(now);
        refreshTokenRepository.deleteExpired(now);
    }

    @Transactional(readOnly = true)
    public UserResponse getCurrentUser(String authorizationHeader) {
        String token = extractBearerToken(authorizationHeader);
        ParsedToken parsed = verifyActiveToken(token)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", "Invalid or expired token"));
        UserAccount user = userRepository.findById(parsed.subject())
                .filter(UserAccount::isEnabled)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "USER_NOT_FOUND", "User account no longer exists"));
        return toUserResponse(user);
    }

    @Transactional(readOnly = true)
    public IntrospectResponse introspect(String authorizationHeader, String bodyToken) {
        String token = (bodyToken != null && !bodyToken.isBlank())
                ? bodyToken.trim()
                : extractBearerToken(authorizationHeader);
        Optional<ParsedToken> parsedOpt = verifyActiveToken(token);
        if (parsedOpt.isEmpty()) {
            return IntrospectResponse.inactive();
        }
        ParsedToken parsed = parsedOpt.get();
        Optional<UserAccount> userOpt = userRepository.findById(parsed.subject());
        if (userOpt.isEmpty() || !userOpt.get().isEnabled()) {
            return IntrospectResponse.inactive();
        }
        UserAccount user = userOpt.get();
        return new IntrospectResponse(
                true,
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRoleList(),
                parsed.jti(),
                parsed.issuer(),
                parsed.expiresAt().getEpochSecond()
        );
    }

    @Transactional(readOnly = true)
    public UserResponse lookupUserByUsername(String authorizationHeader, String targetUsername) {
        String token = extractBearerToken(authorizationHeader);
        ParsedToken parsed = verifyActiveToken(token)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", "Invalid or expired token"));
        UserAccount caller = userRepository.findById(parsed.subject())
                .filter(UserAccount::isEnabled)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "USER_NOT_FOUND", "Caller account not found"));

        boolean privileged = caller.getRoleList().stream()
                .anyMatch(r -> "SYSTEM".equalsIgnoreCase(r) || "ADMIN".equalsIgnoreCase(r));
        if (!privileged) {
            throw new AuthException(HttpStatus.FORBIDDEN, "FORBIDDEN", "SYSTEM or ADMIN role required");
        }

        UserAccount target = userRepository.findByUsernameNormalized(normalize(targetUsername))
                .orElseThrow(() -> new AuthException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND",
                        "User not found: " + targetUsername));
        return toUserResponse(target);
    }

    @Transactional(readOnly = true)
    public SsoCodeResponse createSsoCode(String authorizationHeader) {
        String token = extractBearerToken(authorizationHeader);
        ParsedToken parsed = verifyActiveToken(token)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", "Invalid or expired token"));
        UserAccount user = userRepository.findById(parsed.subject())
                .filter(UserAccount::isEnabled)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "USER_NOT_FOUND", "User account no longer exists"));
        Instant now = Instant.now();
        ssoCodes.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(now));
        String code = generateOpaqueToken();
        ssoCodes.put(code, new SsoCodeEntry(user.getId(), now.plusSeconds(SSO_CODE_TTL_SECONDS)));
        return new SsoCodeResponse(code, SSO_CODE_TTL_SECONDS);
    }

    @Transactional
    public TokenResponse exchangeSsoCode(String rawCode) {
        if (rawCode == null || rawCode.isBlank()) {
            throw new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_SSO_CODE", "Invalid or expired SSO code");
        }
        Instant now = Instant.now();
        SsoCodeEntry entry = ssoCodes.remove(rawCode.trim());
        if (entry == null || entry.expiresAt().isBefore(now)) {
            throw new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_SSO_CODE", "Invalid or expired SSO code");
        }
        UserAccount user = userRepository.findById(entry.userId())
                .filter(UserAccount::isEnabled)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "USER_DISABLED", "Account is unavailable"));
        return issueTokenPair(user, UUID.randomUUID().toString());
    }

    @Transactional
    public void ensureBootstrapUser(String username, String email, String rawPassword, String roles) {
        if (username == null || username.isBlank() || rawPassword == null || rawPassword.isBlank()) {
            return;
        }
        String trimmedUsername = username.trim();
        String usernameNormalized = normalize(trimmedUsername);
        if (userRepository.existsByUsernameNormalized(usernameNormalized)) {
            return;
        }
        String cleanEmail = (email == null || email.isBlank()) ? null : email.trim();
        String emailNormalized = cleanEmail == null ? null : normalize(cleanEmail);
        if (emailNormalized != null && userRepository.existsByEmailNormalized(emailNormalized)) {
            return;
        }

        UserAccount user = new UserAccount(
                UUID.randomUUID().toString(),
                trimmedUsername,
                usernameNormalized,
                cleanEmail,
                emailNormalized,
                passwordEncoder.encode(rawPassword),
                roles,
                true,
                Instant.now()
        );
        userRepository.save(user);
        log.info("Bootstrapped common-auth user '{}' with roles={}", trimmedUsername, roles);
    }

    private TokenResponse issueTokenPair(UserAccount user, String familyId) {
        Instant now = Instant.now();
        String accessToken = jwtTokenService.generateAccessToken(user);
        String rawRefresh = generateOpaqueToken();
        RefreshToken refreshEntity = new RefreshToken(
                UUID.randomUUID().toString(),
                user.getId(),
                familyId,
                sha256Hex(rawRefresh),
                now.plusSeconds(refreshTokenTtlSeconds),
                now
        );
        refreshTokenRepository.save(refreshEntity);
        return new TokenResponse(
                accessToken,
                rawRefresh,
                "Bearer",
                jwtTokenService.getAccessTokenTtlSeconds(),
                toUserResponse(user)
        );
    }

    private Optional<ParsedToken> verifyActiveToken(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        Optional<ParsedToken> parsed = jwtTokenService.parseAndVerify(token);
        if (parsed.isEmpty()) {
            return Optional.empty();
        }
        if (revokedAccessTokenRepository.existsById(parsed.get().jti())) {
            return Optional.empty();
        }
        return parsed;
    }

    private static String extractBearerToken(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.startsWith(BEARER_PREFIX)) {
            return null;
        }
        String token = authorizationHeader.substring(BEARER_PREFIX.length()).trim();
        return token.isEmpty() ? null : token;
    }

    private static UserResponse toUserResponse(UserAccount user) {
        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRoleList(),
                user.getCreatedAt()
        );
    }

    private static String generateOpaqueToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return B64_URL.encodeToString(bytes);
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String normalize(String value) {
        return value.trim().toLowerCase(Locale.ROOT);
    }

    private record SsoCodeEntry(String userId, Instant expiresAt) {}
}
