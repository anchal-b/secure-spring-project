# STRIDE Threat Model

This expands the [threat model in /docs](docs/Threat%20Model%20and%20Control%20Mapping.pdf) to all six STRIDE categories and links each control to the code that implements it.

**System:** API client → Spring Boot REST API (Docker container) → H2 database.
**Trust boundaries:** client to API (untrusted input over HTTP), and API to database.

| STRIDE | Threat | Control | Where | NIST CSF | ISO 27001 |
|---|---|---|---|---|---|
| **S**poofing | Attacker logs in as another user by guessing or reusing credentials | BCrypt password hashing, signed JWT, account lockout, no default passwords | `AuthController`, `JwtService`, `LoginAttemptService`, `AdminBootstrap` | PR.AC-1, PR.AC-7 | A.9.2, A.9.4 |
| **T**ampering | SQL injection changes queries; attacker edits a JWT to change their role | Parameterized queries, input validation, JWT signature and issuer check | `UserRepository`, `AuthDtos`, `JwtService` | PR.DS-6, PR.IP-1 | A.14.2 |
| **R**epudiation | User denies a login or account action | Audit log of sign-ups, logins, failures and lockouts (no passwords logged) | `AUDIT` logger in `AuthController`, `UserService` | DE.CM-3, PR.PT-1 | A.12.4 |
| **I**nformation disclosure | Password hashes, stack traces or other users' data leak | Response DTOs without password fields, global error handler, `/users/me` uses token identity, H2 console off | `UserController`, `GlobalExceptionHandler`, `application.properties` | PR.DS-1, PR.DS-5 | A.8.2, A.13.2 |
| **D**enial of service | Login flood or password spraying exhausts the service | Account lockout; BCrypt cost tuned; field length limits | `LoginAttemptService`, `AuthDtos` | PR.DS-4 | A.12.1 |
| **E**levation of privilege | Normal user reaches admin functions or registers as admin | Deny-by-default, role-based access, registration always assigns USER | `SecurityConfig`, `UserService.register` | PR.AC-4 | A.9.1, A.9.2 |

## Residual risks

- Lockout state is in memory: it resets on restart and is not shared across servers. An attacker could also lock out a known username on purpose; IP-based rate limiting would reduce that.
- JWTs cannot be revoked before they expire. The 15-minute expiry limits the window; a deny list keyed on the token ID (`jti`) is the next step.
- No multi-factor authentication yet.
- H2 is an in-memory demo database; production would use PostgreSQL with encryption at rest and a least-privilege account.
