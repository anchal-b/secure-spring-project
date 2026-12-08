package com.cybersecurity.secureapp.controller;

import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.cybersecurity.secureapp.dto.AuthDtos.LoginRequest;
import com.cybersecurity.secureapp.dto.AuthDtos.RegisterRequest;
import com.cybersecurity.secureapp.dto.AuthDtos.TokenResponse;
import com.cybersecurity.secureapp.exception.ApiException;
import com.cybersecurity.secureapp.model.User;
import com.cybersecurity.secureapp.security.JwtService;
import com.cybersecurity.secureapp.security.LoginAttemptService;
import com.cybersecurity.secureapp.service.UserService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private static final Logger AUDIT = LoggerFactory.getLogger("AUDIT");

    private final UserService userService;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final LoginAttemptService loginAttempts;
    /** Hash of a random value, compared against when the user does not exist (see login). */
    private final String dummyHash;

    public AuthController(UserService userService, PasswordEncoder passwordEncoder,
                          JwtService jwtService, LoginAttemptService loginAttempts) {
        this.userService = userService;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.loginAttempts = loginAttempts;
        this.dummyHash = passwordEncoder.encode(java.util.UUID.randomUUID().toString());
    }

    @PostMapping("/register")
    public ResponseEntity<Map<String, String>> register(@Valid @RequestBody RegisterRequest req) {
        userService.register(req.username(), req.password());
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("message", "User created"));
    }

    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody LoginRequest req) {
        if (loginAttempts.isLocked(req.username())) {
            AUDIT.warn("event=login_blocked username={}", req.username());
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "Too many failed attempts. Try again later.");
        }

        User user = userService.findByUsername(req.username()).orElse(null);
        // Always run a BCrypt check, even for unknown users, so response time does not reveal
        // which usernames exist. The error message is also identical in both cases.
        String hash = user != null ? user.passwordHash() : dummyHash;
        boolean ok = passwordEncoder.matches(req.password(), hash) && user != null;

        if (!ok) {
            loginAttempts.recordFailure(req.username());
            AUDIT.warn("event=login_failed username={}", req.username());
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid username or password");
        }

        loginAttempts.recordSuccess(req.username());
        AUDIT.info("event=login_success username={}", user.username());
        String token = jwtService.issueToken(user.username(), user.role().name());
        return new TokenResponse(token, "Bearer", jwtService.expirySeconds());
    }
}
