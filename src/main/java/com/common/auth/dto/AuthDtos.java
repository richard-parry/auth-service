package com.common.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

public final class AuthDtos {

    private AuthDtos() {}

    public record RegisterRequest(
            @NotBlank(message = "Username is required")
            @Size(min = 3, max = 60, message = "Username must be between 3 and 60 characters")
            @Pattern(regexp = "^[A-Za-z0-9._-]+$", message = "Username may only contain letters, numbers, '.', '_', and '-'")
            String username,

            @Email(message = "Email must be valid")
            @Size(max = 255, message = "Email must be at most 255 characters")
            String email,

            @NotBlank(message = "Password is required")
            @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
            String password
    ) {}

    public record LoginRequest(
            @NotBlank(message = "Username or email is required")
            String username,

            @NotBlank(message = "Password is required")
            String password
    ) {}

    public record RefreshRequest(
            @NotBlank(message = "Refresh token is required")
            String refreshToken
    ) {}

    public record LogoutRequest(String refreshToken) {}

    public record IntrospectRequest(String token) {}

    public record SsoCodeResponse(String code, long expiresIn) {}

    public record SsoExchangeRequest(
            @NotBlank(message = "SSO code is required")
            String code
    ) {}

    public record UserResponse(
            String id,
            String username,
            String email,
            List<String> roles,
            Instant createdAt
    ) {}

    public record TokenResponse(
            String accessToken,
            String refreshToken,
            String tokenType,
            long expiresIn,
            UserResponse user
    ) {}

    public record IntrospectResponse(
            boolean active,
            String sub,
            String username,
            String email,
            List<String> roles,
            String jti,
            String iss,
            Long exp
    ) {
        public static IntrospectResponse inactive() {
            return new IntrospectResponse(false, null, null, null, null, null, null, null);
        }
    }

    public record ApiError(
            int status,
            String code,
            String error,
            String message,
            Instant timestamp
    ) {
        public static ApiError of(int status, String code, String message) {
            return new ApiError(status, code, message, message, Instant.now());
        }
    }
}
