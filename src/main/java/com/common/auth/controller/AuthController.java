package com.common.auth.controller;

import com.common.auth.dto.AuthDtos.IntrospectRequest;
import com.common.auth.dto.AuthDtos.IntrospectResponse;
import com.common.auth.dto.AuthDtos.LoginRequest;
import com.common.auth.dto.AuthDtos.LogoutRequest;
import com.common.auth.dto.AuthDtos.RefreshRequest;
import com.common.auth.dto.AuthDtos.RegisterRequest;
import com.common.auth.dto.AuthDtos.SsoCodeResponse;
import com.common.auth.dto.AuthDtos.SsoExchangeRequest;
import com.common.auth.dto.AuthDtos.TokenResponse;
import com.common.auth.dto.AuthDtos.UserResponse;
import com.common.auth.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<TokenResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request));
    }

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest servletRequest
    ) {
        return ResponseEntity.ok(authService.login(request, resolveClientIp(servletRequest)));
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refresh(@Valid @RequestBody RefreshRequest request) {
        return ResponseEntity.ok(authService.refresh(request.refreshToken()));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody(required = false) LogoutRequest request
    ) {
        authService.logout(authorization, request != null ? request.refreshToken() : null);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/me")
    public ResponseEntity<UserResponse> me(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization
    ) {
        return ResponseEntity.ok(authService.getCurrentUser(authorization));
    }

    @PostMapping("/introspect")
    public ResponseEntity<IntrospectResponse> introspect(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody(required = false) IntrospectRequest request
    ) {
        return ResponseEntity.ok(authService.introspect(authorization, request != null ? request.token() : null));
    }

    @GetMapping("/users/{username}")
    public ResponseEntity<UserResponse> lookupUser(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @PathVariable String username
    ) {
        return ResponseEntity.ok(authService.lookupUserByUsername(authorization, username));
    }

    @PostMapping("/sso-code")
    public ResponseEntity<SsoCodeResponse> createSsoCode(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization
    ) {
        return ResponseEntity.ok(authService.createSsoCode(authorization));
    }

    @PostMapping("/sso-exchange")
    public ResponseEntity<TokenResponse> exchangeSsoCode(@Valid @RequestBody SsoExchangeRequest request) {
        return ResponseEntity.ok(authService.exchangeSsoCode(request.code()));
    }

    private static String resolveClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
