package com.cybersecurity.secureapp.vulnerable;

/**
 * INTENTIONALLY VULNERABLE: a secret hard-coded in source code.
 * Anyone with access to the repository (or the compiled jar) can read it.
 * The secure version reads secrets from environment variables; see application.properties.
 */
public final class HardcodedSecret {

    public static final String DB_PASSWORD = "admin123";

    private HardcodedSecret() {
    }
}
