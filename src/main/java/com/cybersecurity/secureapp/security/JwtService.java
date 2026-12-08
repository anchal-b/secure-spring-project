package com.cybersecurity.secureapp.security;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Optional;
import java.util.UUID;

import javax.crypto.SecretKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

/**
 * Issues and checks signed JWTs (HMAC-SHA256).
 * - Short expiry (15 minutes by default) limits the damage if a token is stolen.
 * - Each token has a unique ID (jti) so it could be added to a deny list later.
 * - The signing key comes from the JWT_SECRET environment variable, never from code.
 */
@Service
public class JwtService {

    private static final Logger LOG = LoggerFactory.getLogger(JwtService.class);
    private static final String ISSUER = "secureapp";

    private final SecretKey key;
    private final Duration expiry;

    public JwtService(@Value("${security.jwt.secret:}") String secret,
                      @Value("${security.jwt.expiry-minutes:15}") long expiryMinutes) {
        if (secret == null || secret.isBlank()) {
            LOG.warn("JWT_SECRET is not set; using a random key. Tokens will not survive a restart.");
            this.key = Jwts.SIG.HS256.key().build();
        } else {
            byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
            if (bytes.length < 32) {
                throw new IllegalStateException("JWT_SECRET must be at least 32 characters (256 bits)");
            }
            this.key = Keys.hmacShaKeyFor(bytes);
        }
        this.expiry = Duration.ofMinutes(expiryMinutes);
    }

    public String issueToken(String username, String role) {
        Instant now = Instant.now();
        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .issuer(ISSUER)
                .subject(username)
                .claim("role", role)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(expiry)))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    /** Returns the claims if the signature, issuer and expiry are all valid; otherwise empty. */
    public Optional<Claims> validate(String token) {
        try {
            return Optional.of(Jwts.parser()
                    .verifyWith(key)
                    .requireIssuer(ISSUER)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload());
        } catch (JwtException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public long expirySeconds() {
        return expiry.toSeconds();
    }
}
