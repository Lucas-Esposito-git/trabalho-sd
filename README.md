# SA3 Marketplace Multi-Tenant com gRPC

**Faculdade SENAI Fatesg · ADS · Desenvolvimento de Sistemas Distribuídos**
Atividade de Recuperação: Arquitetura SA3 distribuída com gRPC, **Opção 6: SA3 para Plataforma de E-Commerce Multi-Tenant (Marketplace)**
Aluno: Lucas Gabriel Esposito de Oliveira (RA 2745293) · Docente: Prof. Ramyres P. Aquino

Protótipo em Java 21 e gRPC de um serviço distribuído com autenticação, autorização e auditoria (SA3). Ele controla o acesso de lojistas, entregadores e administradores a uma plataforma de marketplace.

- **Autenticação:** o `identity-service` emite tokens JWT assinados com RS256. O token vai no header `authorization` dos metadados gRPC, e cada serviço o valida localmente com a chave pública.
- **Autorização:** RBAC no `ServerInterceptor` (papel × método gRPC, com negação por padrão) e ABAC na camada de serviço. O ABAC isola os dados de cada lojista (tenant), limita o entregador aos pedidos atribuídos a ele, controla as transições de status por papel e pela máquina de estados e limita quanto um lojista pode variar um preço.
- **Auditoria:** o `audit-service` mantém uma trilha append-only, gravada via mTLS, com encadeamento de hashes SHA-256, relógio lógico de Lamport e timestamp físico. Cada registro guarda usuário, operação, recurso, IP/porta, nó de origem e resultado. Toda tentativa de acesso é registrada, e as alterações de preço e de status guardam o valor anterior e o novo.
- **Transporte:** TLS 1.3 em todos os canais e mTLS obrigatório na comunicação com a auditoria, usando uma PKI própria gerada na subida do ambiente.
- **Infraestrutura:** Dockerfile multi-stage (usuário não-root, sistema de arquivos somente leitura) e Docker Compose com rede interna isolada para o banco.

---

## 1. Arquitetura

```mermaid
flowchart LR
    subgraph frontend["rede frontend"]
        CLI["marketplace-client<br/>(demo / bench)"]
    end
    subgraph services["serviços gRPC (Java 21)"]
        ID["identity-service :50051<br/>Login → JWT RS256"]
        MK["marketplace-service :50052<br/>Catalog · Order · Payout"]
        AU["audit-service :50053<br/>trilha append-only + hash chain"]
    end
    subgraph backend["rede backend (internal)"]
        PG[("PostgreSQL 16<br/>identity_db · marketplace_db · audit_db")]
    end
    CLI -- "TLS 1.3 + JWT" --> ID
    CLI -- "TLS 1.3 + JWT" --> MK
    CLI -- "mTLS + JWT (ADMIN)" --> AU
    ID -- "mTLS (CN=identity-service)" --> AU
    MK -- "mTLS (CN=marketplace-service)" --> AU
    ID --> PG
    MK --> PG
    AU --> PG
```

Cadeia de interceptadores aplicada em cada chamada (`Sa3Interceptors.secure`):

```
cliente ─► [1] AuditInterceptor ─► [2] JwtAuthenticationInterceptor ─► [3] RbacAuthorizationInterceptor ─► serviço (ABAC)
                    ▲                                                                                        │
                    └──────────── close(status): grava 1 evento de auditoria por tentativa ◄────────────────┘
```

Os diagramas completos (componentes, sequência e trilha) estão em [`docs/diagramas`](docs/diagramas).

## 2. Estrutura do repositório

```
trabalho-sd/
├── sa3-proto/                    # contratos Protocol Buffers (.proto) → stubs gRPC gerados no build
│   └── src/main/proto/           # common.proto · identity.proto · marketplace.proto · audit.proto
├── sa3-common/                   # biblioteca de segurança compartilhada
│   └── .../common/
│       ├── grpc/                 # AuditInterceptor, JwtAuthenticationInterceptor, RbacAuthorizationInterceptor, RbacPolicy
│       ├── security/             # JwtIssuer, JwtVerifier (RS256), AuthPrincipal, PemUtils
│       ├── audit/                # AuditEmitter, GrpcAuditPublisher (outbox + client streaming)
│       ├── clock/                # LamportClock
│       └── tls/                  # TlsSupport (TLS 1.3 / mTLS, CN do certificado)
├── identity-service/             # autenticação: Login (BCrypt + rate limit) → JWT
├── marketplace-service/          # recursos protegidos: catálogo, pedidos (com streaming), repasses; ABAC
├── audit-service/                # trilha de auditoria imutável (hash chain, Lamport, verificação)
├── marketplace-client/           # cliente gRPC: roteiro de validação (demo) e benchmark
├── infra/postgres/init/          # criação dos bancos, usuários com privilégio mínimo, triggers append-only, dados de demo
├── scripts/gen-certs.sh          # PKI: CA, certificados mTLS (EC P-256) e chaves JWT (RSA 2048)
├── Dockerfile                    # multi-stage: build + 1 estágio por serviço + gerador de certificados
└── docker-compose.yml            # orquestração completa com redes isoladas e healthchecks
```

## 3. Como executar

### Pré-requisitos
- **Docker Desktop** (ou Docker Engine) com **Docker Compose v2**.
- Não é necessário ter Java nem Maven instalados: a compilação acontece dentro do container.

### Subir tudo e rodar a demonstração

```bash
git clone https://github.com/Lucas-Esposito-git/trabalho-sd.git
cd trabalho-sd
docker compose up --build
```

A ordem de inicialização é garantida por `depends_on` + `healthcheck`:

1. `certs` gera a CA, os certificados e as chaves JWT (uma única vez, em volume);
2. `postgres` cria os três bancos, os usuários e os dados de demonstração;
3. `audit-service` → `identity-service` e `marketplace-service`;
4. `client` executa o **roteiro de validação** e termina.

Ao final aparece a tabela de cenários, seguida de `RESULTADO: N/N cenarios com o comportamento esperado`.

Execução em segundo plano (recomendado para inspecionar):

```bash
docker compose up -d --build                 # sobe os serviços (o client roda a demo e encerra)
docker compose logs -f client                # acompanha a demonstração
docker compose run --rm client demo          # roda a demonstração de novo (ver observação abaixo)
docker compose run --rm client audit 100     # lista os 100 primeiros registros da trilha
docker compose run --rm client verify        # verifica a integridade da hash chain
docker compose run --rm client bench 1000 8  # latência (p50/p95/p99) e vazão com 8 threads
docker compose down -v                       # encerra e APAGA volumes (banco, certificados)
```

> A demonstração altera o estado dos pedidos. Para executá-la do zero novamente, use
> `docker compose down -v && docker compose up --build`.

### Testes automatizados (opcional, requer JDK 21 + Maven 3.9)

```bash
mvn -B verify
```

Os testes também rodam automaticamente no `docker compose build`. Eles cobrem:
- `JwtVerifierTest`: token válido, expirado, adulterado, `alg:none`, chave e audiência erradas, lojista sem tenant;
- `InterceptorChainTest`: servidor gRPC *in-process* que verifica se cada chamada (aceita ou negada) gera exatamente 1 evento de auditoria;
- `MarketplaceAccessPolicyTest`: regras ABAC e matriz RBAC com negação por padrão;
- `AuditHasherTest`: qualquer alteração na trilha quebra o encadeamento;
- `LamportClockTest`: propriedades do relógio lógico.

## 4. Usuários de demonstração

| Usuário            | Senha       | Papel (RBAC) | Atributos (ABAC)   |
|--------------------|-------------|--------------|--------------------|
| `admin`            | `Admin@123` | ADMIN        | escopo global      |
| `lojista.alfa`     | `Alfa@123`  | MERCHANT     | tenant `loja-alfa` |
| `lojista.beta`     | `Beta@123`  | MERCHANT     | tenant `loja-beta` |
| `entregador.joao`  | `Joao@123`  | COURIER      | sub `u-joao`       |
| `entregador.maria` | `Maria@123` | COURIER      | sub `u-maria`      |

As senhas são gravadas apenas como hash **BCrypt**. Elas podem ser trocadas pelas variáveis `SEED_PASSWORD_*` do identity-service.

## 5. Política de acesso

### RBAC: aplicado no `RbacAuthorizationInterceptor` (antes do código de negócio)

| Método gRPC                               | ADMIN | MERCHANT | COURIER |
|-------------------------------------------|:-----:|:--------:|:-------:|
| `IdentityService/Login`                   | público | público | público |
| `IdentityService/WhoAmI`                  | ✔ | ✔ | ✔ |
| `CatalogService/ListProducts`             | ✔ | ✔ | ✘ |
| `CatalogService/UpdateProductPrice`       | ✔ | ✔ | ✘ |
| `OrderService/ListOrders` · `GetOrder`    | ✔ | ✔ | ✔ |
| `OrderService/UpdateOrderStatus`          | ✔ | ✔ | ✔ |
| `OrderService/WatchOrders` (stream)       | ✔ | ✔ | ✔ |
| `PayoutService/ListPayouts`               | ✔ | ✔ | ✘ |
| `AuditService/Query` · `VerifyChain`      | ✔ | ✘ | ✘ |
| `AuditService/Append` · `AppendBatch`     | somente certificado mTLS `identity-service` ou `marketplace-service` |

Métodos não listados são **negados por padrão**.

### ABAC: aplicado em `MarketplaceAccessPolicy` (depende dos atributos do recurso)

| Regra | Atributos avaliados |
|-------|---------------------|
| Lojista só lê e altera produtos, pedidos e repasses do próprio tenant, e não pode forjar `merchant_id` | `token.tenant_id` × `recurso.merchant_id` |
| Entregador só lê e altera pedidos atribuídos a ele | `token.sub` × `pedido.courier_id` |
| Lojista pode definir `CONFIRMED`, `READY_FOR_PICKUP` e `CANCELED`; entregador pode definir `IN_TRANSIT` e `DELIVERED` | papel × status de destino |
| Toda transição respeita a máquina de estados (inclusive para ADMIN) | status atual × status de destino |
| Lojista não pode variar o preço em mais de 50% numa única operação | preço atual × preço novo |
| O stream `WatchOrders` só entrega eventos visíveis ao assinante e é encerrado quando o JWT expira | mesmas regras de leitura + `exp` |

## 6. Decisões de segurança

| Tema | Decisão |
|------|---------|
| Assinatura do JWT | RS256 (assimétrica): só o identity-service tem a chave privada, montada num volume exclusivo (`jwt-signing`). Os demais serviços validam com a chave pública, sem chamada remota. |
| Validação do JWT | assinatura, algoritmo fixado (RS256), `iss`, `aud`, `exp`/`nbf` (tolerância de 30 s), claims obrigatórias. Validade de 15 min. |
| Login | BCrypt (custo 10), tempo constante para usuário inexistente, bloqueio temporário após 5 falhas em 5 min. |
| Auditoria completa | o `AuditInterceptor` é o interceptor **mais externo**, então até as chamadas rejeitadas na autenticação geram registro. |
| Auditoria *fail-closed* | as alterações de preço e de status só são confirmadas (commit) depois que o audit-service confirma o evento. Se a auditoria estiver indisponível, a operação é desfeita e o cliente recebe `UNAVAILABLE`. |
| Resiliência | eventos de acesso que não puderam ser entregues vão para uma **outbox** em disco e são reenviados por **client streaming** (`AppendBatch`). O `event_id` (UUID) torna o reenvio idempotente. |
| Imutabilidade | o usuário `audit_app` tem apenas `INSERT` e `SELECT`; triggers bloqueiam `UPDATE`, `DELETE` e `TRUNCATE` (inclusive do superusuário); a hash chain SHA-256 detecta adulteração por fora (`VerifyChain`). |
| Ordenação temporal | o relógio de Lamport é propagado no header `x-lamport` e o audit-service atribui a sequência total sob *advisory lock*. Cada registro guarda o timestamp físico do emissor e o de recebimento. |
| Rastreabilidade | `x-request-id` correlaciona a chamada de ponta a ponta; `x-node-id` identifica o nó; IP/porta vêm do transporte; o CN do certificado identifica quem gravou. |
| Banco | um banco e um usuário por serviço, com privilégio mínimo e sem `DELETE`; o PostgreSQL fica numa rede `internal` sem portas publicadas. |
| Containers | usuário não-root (uid 10001), `read_only`, `no-new-privileges`; a chave da CA é descartada após a emissão dos certificados. |

## 7. Limitações conhecidas (discutidas no artigo)

- Não há revogação imediata de JWT (lista de `jti` revogados ou *introspection*). A mitigação é a validade curta.
- O limitador de tentativas de login e o barramento de eventos do `WatchOrders` ficam em memória, portanto não são compartilhados entre réplicas.
- O audit-service serializa a escrita (lock global da cadeia), o que limita a vazão de escrita da auditoria.
- A PKI é local e não faz rotação automática de certificados e chaves. Em produção, o recomendado seria Vault/KMS e um *service mesh*.
- As senhas padrão do ambiente de desenvolvimento estão no compose. Em produção, use `.env`/secrets (ver `.env.example`).

## 8. Portas

| Serviço | Porta | Publicada no host | Transporte |
|---------|-------|-------------------|------------|
| identity-service | 50051 | sim | TLS 1.3 |
| marketplace-service | 50052 | sim | TLS 1.3 |
| audit-service | 50053 | não | mTLS (TLS 1.3) |
| postgres | 5432 | não (rede interna) | - |

## 9. Resultados dos testes

A pasta [`docs/resultados`](docs/resultados) guarda a saída real das execuções usadas no artigo:

- `demo.txt`: roteiro completo, com 38/38 cenários no comportamento esperado;
- `bench-1000-8.txt`: latências (média, p50, p95, p99) e vazão com 8 threads;
- `audit-100.txt`: primeiros 100 registros da trilha;
- `auditoria-fora-do-ar.txt`: alteração de preço recusada com `UNAVAILABLE` enquanto o audit-service estava parado, seguida do reenvio da outbox e da verificação da cadeia;
- `imutabilidade-banco.txt`: `UPDATE`, `DELETE` e `TRUNCATE` na trilha recusados, inclusive para o superusuário.

Essas execuções foram feitas com os serviços e o PostgreSQL 16 rodando direto no Windows (AMD Ryzen 5 4600G, 16 GB de RAM), com as mesmas variáveis de ambiente, certificados e scripts SQL usados pelo `docker-compose.yml`.

## 10. Solução de problemas

- **`client` termina com `[!] Os dados ja foram alterados`**: rode `docker compose down -v && docker compose up --build`.
- **Erro de permissão ao ler certificados**: remova os volumes antigos (`docker compose down -v`) para que o serviço `certs` gere tudo de novo com o dono correto.
- **No Windows, scripts com `\r`**: o `.gitattributes` força LF nos scripts. Se o repositório foi clonado antes dele existir, clone-o novamente.
