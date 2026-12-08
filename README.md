# Secure Spring Boot REST API

A Spring Boot REST API built in two stages to practice secure development:

1. **Vulnerable baseline.** A deliberately insecure version with SQL injection, plain-text passwords, hard-coded credentials and no access control. It lives in the `vulnerable` package and only loads with the `vulnerable` Spring profile.
2. **Hardened version.** The same features rebuilt with security controls, each one identified through STRIDE threat modeling, scored in a risk assessment and backed by an automated test.

The documents in [`/docs`](docs) cover the threat model, risk assessment, access control policy and lessons learned. [`THREAT_MODEL.md`](THREAT_MODEL.md) maps every STRIDE category to the code that addresses it.

---

## Security controls

| Risk | Vulnerable baseline | Hardened version | Test |
|---|---|---|---|
| SQL injection | SQL built by string concatenation | Parameterized queries (`UserRepository`) and input validation | `sqlInjectionPayloadIsTreatedAsPlainData` |
| Credential theft | Passwords stored in plain text | BCrypt with cost factor 12 (`SecurityConfig`) | `passwordsAreStoredAsBcryptHashes` |
| Broken authentication | Hard-coded `admin` / `admin123` | JWT (HS256, 15-minute expiry, issuer check) | `loginReturnsJwtThatUnlocksOwnProfile`, `tamperedTokenIsRejected` |
| Missing access control | Every endpoint public | Deny by default, role-based access (USER / ADMIN) | `requestsWithoutTokenAreRejected`, `regularUserCannotReachAdminEndpoint` |
| Insecure direct object reference | Any user readable by name | `/users/me` takes identity from the token, not the URL | `loginReturnsJwtThatUnlocksOwnProfile` |
| Brute force | Unlimited login attempts | Account lockout after repeated failures | `accountLocksAfterRepeatedFailures` |
| Username enumeration | n/a | Same error and similar timing for wrong password and unknown user | `wrongPasswordAndUnknownUserGiveSameError` |
| Hard-coded secrets | Password in `HardcodedSecret.java` | Secrets read from environment variables | n/a |
| Weak passwords | No rules | 8+ characters with upper, lower and a number | `weakPasswordAndBadUsernameAreRejected` |
| Information disclosure | Raw errors returned | Global exception handler; no stack traces; H2 console off | n/a |
| Repudiation | No logging | Audit log of sign-ups, logins, failures and lockouts | n/a |
| Vulnerable dependencies | `commons-collections 3.2.1` (CVE-2015-7501) | Removed; OWASP Dependency-Check fails the build on CVSS 7 or higher | `mvn verify -Psecurity-scan` |

`VulnerableBaselineTest` proves the baseline really is exploitable: the same `' OR '1'='1` payload that the hardened API treats as plain data dumps every user and password from the vulnerable endpoint.

---

## Tech stack

Java 17 · Spring Boot 3.3 · Spring Security · Spring JDBC · H2 · BCrypt · JJWT 0.12 · JUnit 5 / MockMvc · OWASP Dependency-Check · Docker · GitHub Actions

---

## Running it

```bash
# Run the tests
mvn test

# Run the hardened API
export JWT_SECRET="replace-with-a-random-string-of-at-least-32-chars"
export ADMIN_PASSWORD="ChooseAStrongPassw0rd"
mvn spring-boot:run

# Run the vulnerable baseline for a demo (never deploy this)
mvn spring-boot:run -Dspring-boot.run.profiles=vulnerable

# Dependency vulnerability scan
mvn verify -Psecurity-scan

# Docker
docker build -t secureapp .
docker run -p 8080:8080 -e JWT_SECRET="..." -e ADMIN_PASSWORD="..." secureapp
```

## Endpoints

| Method | Path | Access |
|---|---|---|
| POST | `/auth/register` | Public |
| POST | `/auth/login` | Public, returns a JWT |
| GET | `/users/me` | Any signed-in user |
| GET | `/users/admin/{username}` | ADMIN only |
| * | `/vulnerable/**` | Only with the `vulnerable` profile |

Example:

```bash
curl -X POST localhost:8080/auth/register -H "Content-Type: application/json" \
     -d '{"username":"alice","password":"Str0ngPass"}'

TOKEN=$(curl -s -X POST localhost:8080/auth/login -H "Content-Type: application/json" \
     -d '{"username":"alice","password":"Str0ngPass"}' | jq -r .accessToken)

curl localhost:8080/users/me -H "Authorization: Bearer $TOKEN"
```

---

## Next steps

- Refresh tokens with rotation, and a token deny list for logout
- Multi-factor authentication (recommended in the risk assessment)
- Rate limiting by IP address, and shared lockout counters (for example Redis) for multiple servers
- Move from H2 to PostgreSQL with a least-privilege database account
- Add SAST (SonarQube) to the CI pipeline
