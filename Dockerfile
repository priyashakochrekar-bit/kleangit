# Multi-stage build for KleanGit CLI + Web Playground
FROM maven:3.9.9-eclipse-temurin-17-alpine AS builder
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mvn clean package -DskipTests

FROM eclipse-temurin:17-jre-alpine
WORKDIR /app
COPY --from=builder /app/target/kleangit.jar /app/kleangit.jar
EXPOSE 8080
CMD ["java", "-jar", "/app/kleangit.jar", "web"]
