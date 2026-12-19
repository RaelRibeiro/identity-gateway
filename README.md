# Identity Gateway

Tenant-aware OAuth 2 resource server with Spring Security and Redis revocation.

```mermaid
flowchart LR
A["Bearer JWT"] --> B["Issuer and audience validation"] --> C["Scope and tenant check"] --> D["Redis revocation"] --> E["Profile"]
```

## Run and verify

Set OIDC_ISSUER and OIDC_AUDIENCE to your identity provider, configure SPRING_DATA_REDIS_HOST and run `mvn spring-boot:run` with Java 21. GET /health is public. GET /tenants/blue/profile requires a valid access token with profile.read scope, tenant blue, sub, jti and exp. POST /logout-token revokes that token locally until expiry. Use a dedicated Redis database with persistence and no eviction. Revocation applies to this service only.

The tests use Spring Security test JWTs and a mock Redis client. They check unauthenticated requests, insufficient scope, tenant boundaries, success and revocation. A live issuer and Redis are separate deployment tests. The benchmark covers the public health endpoint only.

```sh
mvn -B test
```

## Local measurements

| Scenario | p50 ms | p95 ms | p99 ms |
|---|---:|---:|---:|
| GET /health | 2.8816 | 7.5152 | 10.7437 |

Run `python benchmarks/http_load.py --port 8083` against the local service. The script warms up with 16 requests, runs 240 validated loopback requests with eight clients and measures 1238.13 requests/s in this run. The [sample log](benchmarks/local.json) records one local run with synthetic data. These numbers describe the measured workload only. Production capacity depends on traffic patterns, external calls and deployment resources.
