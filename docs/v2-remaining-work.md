# SSH MCP v2 roadmap archive

This page preserves upstream planning notes from August 2026. Its issue
numbers, test counts and milestones describe the original project at that time.
For current fork work see the [authorization guide](../documentation/authorization/README.md).

## Configuration reload is implemented

The [configuration loader](../src/config/reload.ts) supports live changes.
The [stdio tests](../test/e2e/config-reload.e2e.test.ts) cover the MCP
`reload-config` tool and SIGHUP. See [Reloading](../README.md#reloading)
for supported changes and restart requirements.

## Tamamlanan (15 madde)

| Madde | Tarih | Açıklama |
|-------|-------|----------|
| WD-1 | 2026-07-11 | OS Keychain wire (`initKeychain()`) |
| WD-2 | 2026-07-11 | ProxyJump wire (`via` field → `forwardOut`) |
| WD-3 | 2026-07-11 | SSH CA certs wire (`cert` → auto-detect `-cert.pub`) |
| WD-4 | 2026-07-11 | OPA docs + README update |
| P1-A | 2026-07-11 | Progress notifications (500ms throttled, bytes + stdout tail) |
| P1-B | 2026-07-11 | Cancel handler (AbortSignal → stream signal) |
| P1-C | 2026-07-11 | MCP Resources (`ssh://connections`, `ssh://connections/{profile}`, `ssh://sessions/{profile}/{session}`) |
| P2-H | 2026-07-11 | HTTP Rate Limiting (token-bucket, MCP-aware 429 + Retry-After, 1MB body cap) |
| P2-J | 2026-07-11 | CodeQL in CI (security-extended + security-and-quality) |
| P2-M | 2026-07-11 | Compliance Mapping (SOC 2, PCI-DSS, ISO 27001, HIPAA) |
| P2-N | 2026-07-11 | Tool-description hash (`--dumpToolHashes`, release artifact) |
| **P2-C** | 2026-08-08 | **OTEL Tracing** — `src/observability/tracer.ts`, `--otelEndpoint` / `--otelServiceName`; span'lar connection, session ve policy katmanlarında. Bağımlılıklar beyan edildi (`@opentelemetry/resources`, `semantic-conventions` — önceden yalnızca npm hoisting sayesinde çözülüyordu) |
| **P2-I** | 2026-08-08 | **changesets Release Pipeline** — major changeset eklendi (`changeset status` → 2.0.0), `changesets.yml` workflow, README migration bölümü, kaldırılan v1 flag'leri için startup guard |
| **P2-L** | 2026-08-08 | **Per-Profile Command Quota** — `commandQuotaPerDay`, kayan 24s penceresi, policy sonrası enforce, `command-quota` ruleId ile audit |
| **P2-A** | 2026-08-08 | **JIT Approval Grants** — `approvalGrantTtlMs`, tam komut + profil + sınıfa bağlı, `approver: "jit-grant"` ile audit, varsayılan kapalı |

## İptal Edilen (6 madde)

| Madde | Sebep |
|-------|-------|
| P1-D Composite session ref (`@`) | Düşük değer — LLM explicit parametrelerle daha iyi çalışır |
| P2-E Interactive password prompt | MCP uyumsuz — stdin JSON-RPC pipe, TTY değil |
| **P2-B** asciinema Session Recording | Kayıt, projenin her yerde uyguladığı redaksiyonu delerdi: ham session I/O'su (sudo şifresi, dosya içerikleri) diske yazılır. Redaksiyon uygulanırsa replay bozulur, uygulanmazsa sır sızar. Değeri bu tavizi karşılamıyor |
| **P2-D** age-encrypted Config | Doküman yazıldığında credential'lar config dosyasındaydı; **v2'de çıkarıldılar** (agent → keychain → env → key file). Geriye şifrelenecek olarak yalnızca host adları ve policy kalıyor, onlar da zaten `0600`/`0700` altında. Yeni bir crypto bağımlılığının koruyacağı şey kalmadı |
| **P2-F** Dynamic Connections | README'nin uyardığı lethal trifecta'yı doğrudan genişletiyor: prompt-injected agent önceden tanımlanmamış bir host'a bağlanabilir. Opt-in ile daraltılabilirdi ama kazanılan esneklik riski karşılamıyor |
| **P2-K** Sigstore Audit Signing | Mevcut hash-chain zaten tamper-evident. Sigstore bunu dışarıdan doğrulanabilir yapardı, ama yalnızca uyumluluk denetimi olan ortamlarda değer katıyor — yeni bağımlılığı şu an haklı çıkarmıyor |

---

## Deferred upstream proposal

The WebUI approval queue and audit viewer were deferred in the original
roadmap. The fork does not depend on a WebUI to reload configuration.

See the [historical readiness report](v2-release-readiness-report.md) for
the original release criteria.
