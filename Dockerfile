# syntax=docker/dockerfile:1
# Dockerfile multi-stage do projeto SA3 Marketplace.
#   build                -> compila todos os modulos Maven e executa os testes
#   identity-service     -> imagem de execucao do provedor de identidade
#   marketplace-service  -> imagem de execucao dos servicos de negocio
#   audit-service        -> imagem de execucao da trilha de auditoria
#   marketplace-client   -> cliente de demonstracao/benchmark
#   certs                -> gerador da PKI (CA, certificados mTLS, chaves JWT)
# O docker-compose.yml seleciona cada estagio com "target".

# Build
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
# 1) somente os POMs: camada de dependencias reaproveitada enquanto os POMs nao mudam
COPY pom.xml .
COPY sa3-proto/pom.xml sa3-proto/
COPY sa3-common/pom.xml sa3-common/
COPY identity-service/pom.xml identity-service/
COPY marketplace-service/pom.xml marketplace-service/
COPY audit-service/pom.xml audit-service/
COPY marketplace-client/pom.xml marketplace-client/
# 2) codigo-fonte e contratos .proto
COPY sa3-proto/src sa3-proto/src
COPY sa3-common/src sa3-common/src
COPY identity-service/src identity-service/src
COPY marketplace-service/src marketplace-service/src
COPY audit-service/src audit-service/src
COPY marketplace-client/src marketplace-client/src
# 3) compila, gera stubs gRPC a partir dos .proto, roda os testes e empacota os fat-jars
RUN --mount=type=cache,target=/root/.m2 mvn -B -ntp package

# Base de execucao (JRE, usuario nao-root)
FROM eclipse-temurin:21-jre AS runtime
RUN groupadd --system --gid 10001 sa3 \
 && useradd --system --uid 10001 --gid sa3 --no-create-home --shell /usr/sbin/nologin sa3 \
 && mkdir -p /app /var/lib/sa3/outbox \
 && chown -R sa3:sa3 /var/lib/sa3
WORKDIR /app
USER sa3
ENV JAVA_OPTS="-XX:MaxRAMPercentage=75 -Djava.security.egd=file:/dev/urandom"
ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/app.jar \"$@\"", "--"]

# Servicos
FROM runtime AS identity-service
COPY --from=build /src/identity-service/target/identity-service.jar /app/app.jar
EXPOSE 50051

FROM runtime AS marketplace-service
COPY --from=build /src/marketplace-service/target/marketplace-service.jar /app/app.jar
EXPOSE 50052

FROM runtime AS audit-service
COPY --from=build /src/audit-service/target/audit-service.jar /app/app.jar
EXPOSE 50053

FROM runtime AS marketplace-client
COPY --from=build /src/marketplace-client/target/marketplace-client.jar /app/app.jar
CMD ["demo"]

# PKI
FROM alpine:3.20 AS certs
RUN apk add --no-cache openssl
COPY scripts/gen-certs.sh /usr/local/bin/gen-certs.sh
RUN chmod +x /usr/local/bin/gen-certs.sh
ENTRYPOINT ["/usr/local/bin/gen-certs.sh", "/certs", "/signing"]
