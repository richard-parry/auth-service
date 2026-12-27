# syntax=docker/dockerfile:1

FROM maven:3.9.12-eclipse-temurin-21 AS builder
WORKDIR /build
COPY pom.xml ./
COPY src ./src
RUN mvn -B package -DskipTests \
    && cp target/common-auth-0.1.0-SNAPSHOT.jar /build/app.jar

FROM eclipse-temurin:21-jre
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system commonauth \
    && useradd --system --gid commonauth --create-home commonauth \
    && mkdir -p /app/data \
    && chown -R commonauth:commonauth /app

WORKDIR /app
COPY --from=builder --chown=commonauth:commonauth /build/app.jar /app/app.jar
USER commonauth
EXPOSE 9000
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
