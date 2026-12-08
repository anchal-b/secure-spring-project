package com.cybersecurity.secureapp.model;

/**
 * A stored user. Only the BCrypt hash of the password is kept, never the password itself.
 */
public record User(int id, String username, String passwordHash, Role role) {
}
