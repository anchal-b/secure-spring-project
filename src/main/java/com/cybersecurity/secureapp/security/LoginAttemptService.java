package com.cybersecurity.secureapp.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Brute-force protection: after too many failed logins for a username, that username is
 * locked for a while. Kept in memory for this demo; a real deployment with several
 * servers would keep these counters in a shared store such as Redis.
 */
@Service
public class LoginAttemptService {

    private record Attempts(int failures, Instant lockedUntil) {
    }

    private final Map<String, Attempts> attempts = new ConcurrentHashMap<>();
    private final int maxAttempts;
    private final Duration lockout;

    public LoginAttemptService(@Value("${security.login.max-attempts:5}") int maxAttempts,
                               @Value("${security.login.lockout-minutes:15}") long lockoutMinutes) {
        this.maxAttempts = maxAttempts;
        this.lockout = Duration.ofMinutes(lockoutMinutes);
    }

    public boolean isLocked(String username) {
        Attempts a = attempts.get(key(username));
        return a != null && a.lockedUntil() != null && Instant.now().isBefore(a.lockedUntil());
    }

    public void recordFailure(String username) {
        attempts.compute(key(username), (k, a) -> {
            int failures = (a == null || isExpired(a)) ? 1 : a.failures() + 1;
            Instant lockedUntil = failures >= maxAttempts ? Instant.now().plus(lockout) : null;
            return new Attempts(failures, lockedUntil);
        });
    }

    public void recordSuccess(String username) {
        attempts.remove(key(username));
    }

    private boolean isExpired(Attempts a) {
        return a.lockedUntil() != null && Instant.now().isAfter(a.lockedUntil());
    }

    private static String key(String username) {
        return username.toLowerCase();
    }
}
