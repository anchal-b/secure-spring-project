package com.cybersecurity.secureapp.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Request and response bodies. Validation rules follow the Access Control Policy in /docs:
 * usernames are restricted to a safe character set, and passwords need at least
 * 8 characters with an uppercase letter, a lowercase letter and a number.
 */
public final class AuthDtos {

    private AuthDtos() {
    }

    public record RegisterRequest(
            @NotBlank
            @Size(min = 3, max = 50)
            @Pattern(regexp = "^[A-Za-z0-9_.-]+$",
                     message = "may contain only letters, numbers, dot, dash and underscore")
            String username,

            @NotBlank
            @Size(min = 8, max = 72)
            @Pattern(regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d).+$",
                     message = "must include an uppercase letter, a lowercase letter and a number")
            String password) {
    }

    public record LoginRequest(
            @NotBlank @Size(max = 50) String username,
            @NotBlank @Size(max = 72) String password) {
    }

    public record TokenResponse(String accessToken, String tokenType, long expiresInSeconds) {
    }

    /** What the API returns about a user. Deliberately excludes the password hash. */
    public record UserResponse(String username, String role) {
    }
}
