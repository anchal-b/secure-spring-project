# Build stage
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B package -DskipTests

# Runtime stage: small JRE image, no build tools, runs as a non-root user
FROM eclipse-temurin:17-jre-alpine
WORKDIR /app
RUN addgroup -S app && adduser -S app -G app
COPY --from=build /app/target/SecureApp-*.jar app.jar
USER app
EXPOSE 8080
# Secrets are passed at runtime: docker run -e JWT_SECRET=... -e ADMIN_PASSWORD=...
ENTRYPOINT ["java", "-jar", "app.jar"]
