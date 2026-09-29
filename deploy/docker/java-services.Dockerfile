# FuzeGate trusted Java services: local functional image for ENV-LOCAL (Docker Compose).
# Not a hardened release image. Phase 17 adds local release manifests, provenance and SBOMs
# (scripts/release.py); building, signing and publishing this image is NOT_RUN (ADR-0023).
# One image holds all service jars; Compose selects the jar per service via `command`.

# maven:3.9.16-eclipse-temurin-25 (Temurin 25.0.4+7, Ubuntu 24.04), pinned by digest 2026-09-23.
FROM maven:3.9.16-eclipse-temurin-25@sha256:dd8e01b3be719853578c07b57ff8d9bbbbfe746f802226f05b19689420815221 AS build
WORKDIR /src
COPY .mvn/ .mvn/
COPY pom.xml ./
COPY java/ java/
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -ntp -DskipTests -Dspotless.check.skip=true package
# Cedar native library for the policy evaluator (ADR-0004 decision 6): extracted at build time from
# the pinned cedar-java 4.10.0 uber jar and checked against the digests recorded in ADR-0004, so
# nothing is extracted into a writable temp directory at runtime.
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.m2 \
    set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) arch=x86_64; sum=ca04f5c6518be16d7a69e74cc1f182ba47a47432c822e007cecb8015dea11d53 ;; \
      arm64) arch=aarch64; sum=8d3fa106228b9a2c59cef6e2250e347ac0d1de14b33e28c719671579ce77a3fc ;; \
      *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out/native && cd /out/native; \
    jar xf /root/.m2/repository/com/cedarpolicy/cedar-java/4.10.0/cedar-java-4.10.0-uber.jar \
      "jne/linux/${arch}/libcedar_java_ffi.so"; \
    mv "jne/linux/${arch}/libcedar_java_ffi.so" libcedar_java_ffi.so; rm -rf jne; \
    echo "${sum}  libcedar_java_ffi.so" | sha256sum -c -

# eclipse-temurin:25.0.4_7-jre-noble (glibc), pinned by digest 2026-09-23.
FROM eclipse-temurin:25.0.4_7-jre-noble@sha256:b573af9e331196fbc42e246da4df24df9b6c556c73e7efddfde0511f1c9508c5
RUN groupadd --system --gid 10001 fuzegate \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin fuzegate \
 && install -d -m 0755 -o root -g root /opt/fuzegate/native
WORKDIR /opt/fuzegate
COPY --from=build /src/java/fuzegate-migrations/target/fuzegate-migrations-exec.jar migrations.jar
COPY --from=build /src/java/fuzegate-broker/target/fuzegate-broker-exec.jar broker.jar
COPY --from=build /src/java/fuzegate-executor/target/fuzegate-executor-exec.jar executor.jar
COPY --from=build /src/java/fuzegate-supervisor/target/fuzegate-supervisor-exec.jar supervisor.jar
# Test fixture and DEV/CI-only tooling. They share the image for convenience in local profiles only;
# devtools refuses to run outside DEV/CI, and the provider is the synthetic protected system.
COPY --from=build /src/java/fuzegate-provider/target/fuzegate-provider-exec.jar provider.jar
COPY --from=build /src/java/fuzegate-devtools/target/fuzegate-devtools-exec.jar devtools.jar
# Root-owned and read-only; the broker passes this path and its digest only to evaluator processes.
COPY --from=build --chown=0:0 /out/native/libcedar_java_ffi.so /opt/fuzegate/native/libcedar_java_ffi.so
# COPY --chmod would also apply the file mode to the directory (not searchable); set both here.
RUN chmod 0755 /opt/fuzegate/native && chmod 0444 /opt/fuzegate/native/libcedar_java_ffi.so
USER 10001:10001
ENTRYPOINT ["java", "-XX:+ExitOnOutOfMemoryError", "-XX:MaxRAMPercentage=75", "-jar"]
CMD ["broker.jar"]
