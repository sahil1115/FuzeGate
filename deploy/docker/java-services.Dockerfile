# FuzeGate trusted Java services: local functional image for ENV-LOCAL (Docker Compose).
# Not a hardened release image: provenance, SBOM and signing arrive in Phase 17.
# One image holds all service jars; Compose selects the jar per service via `command`.

# maven:3.9.16-eclipse-temurin-25 (Temurin 25.0.4+7, Ubuntu 24.04), pinned by digest 2026-09-23.
FROM maven:3.9.16-eclipse-temurin-25@sha256:dd8e01b3be719853578c07b57ff8d9bbbbfe746f802226f05b19689420815221 AS build
WORKDIR /src
COPY .mvn/ .mvn/
COPY pom.xml ./
COPY java/ java/
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -ntp -DskipTests -Dspotless.check.skip=true package

# eclipse-temurin:25.0.4_7-jre-noble (glibc), pinned by digest 2026-09-23.
FROM eclipse-temurin:25.0.4_7-jre-noble@sha256:b573af9e331196fbc42e246da4df24df9b6c556c73e7efddfde0511f1c9508c5
RUN groupadd --system --gid 10001 fuzegate \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin fuzegate
WORKDIR /opt/fuzegate
COPY --from=build /src/java/fuzegate-migrations/target/fuzegate-migrations-exec.jar migrations.jar
COPY --from=build /src/java/fuzegate-broker/target/fuzegate-broker.jar broker.jar
COPY --from=build /src/java/fuzegate-executor/target/fuzegate-executor.jar executor.jar
COPY --from=build /src/java/fuzegate-supervisor/target/fuzegate-supervisor.jar supervisor.jar
USER 10001:10001
ENTRYPOINT ["java", "-XX:+ExitOnOutOfMemoryError", "-XX:MaxRAMPercentage=75", "-jar"]
CMD ["broker.jar"]
