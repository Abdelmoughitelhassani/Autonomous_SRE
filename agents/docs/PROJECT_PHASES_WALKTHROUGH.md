# Autonomous SRE — parcours complet des phases 1 à 3

> État du dépôt au **2026-10-20**, revu le **2026-10-21**. Document rédigé à partir du code, de la configuration,
> des documents existants et de diagnostics en lecture seule. Il ne remplace pas les références détaillées ;
> il les relie et dit ce qui est vérifié, ce qui est historique et ce qui reste à faire.
>
> **Aucune suite de tests (pytest) n'a été exécutée pour rédiger ou réviser ce document.** Les seules
> exécutions de code ont été : l'import du catalogue Prometheus pour en compter les modèles, et le rejeu
> hors ligne de la fenêtre `pass5` (heuristique offline, conteneur sans réseau, sources et données montées
> en lecture seule, rien d'écrit) — voir §7.4. Tous les autres résultats de tests ou d'évaluation cités sont
> **historiques**.
>
> Légende utilisée partout :
>
> | Marque | Sens |
> |---|---|
> | **[vérifié]** | constaté le 2026-10-20 dans le code, la configuration ou par une commande en lecture seule |
> | **[historique]** | résultat produit lors d'une session précédente (date indiquée), non ré-exécuté pour ce document |
> | **[hypothèse]** | explication plausible, non démontrée |
> | **[à faire]** | travail futur, rien n'existe dans le code |
>
> Références détaillées à lire en complément :
> `docs/PROJECT_WALKTHROUGH.md` (phase 1, fichier par fichier), `docs/incident-simulator.md` (phase 2),
> `agents/README.md` et `agents/docs/evaluation.md` (phase 3), `agents/docs/tempo-recovery.md` (Tempo),
> `docs/architecture.md`, `docs/service-topology.md`, `docs/spec/Autonomous_SRE_Incident_Response_Specification.pdf`.

## Sommaire

1. [Vision et objectifs du projet](#1-vision-et-objectifs-du-projet)
2. [Architecture globale](#2-architecture-globale)
3. [Phase 1 — Sandbox e-commerce](#3-phase-1--sandbox-e-commerce)
4. [Phase 2 — Incident Simulator](#4-phase-2--incident-simulator)
5. [Observabilité](#5-observabilité)
6. [Phase 3 — Agents d'investigation](#6-phase-3--agents-dinvestigation)
7. [Metrics v1 versus Metrics v2](#7-metrics-v1-versus-metrics-v2)
8. [Harness d'évaluation `sre_eval/`](#8-harness-dévaluation-sre_eval)
9. [LLM et fournisseurs](#9-llm-et-fournisseurs)
10. [Tests et état du dépôt](#10-tests-et-état-du-dépôt)
11. [Difficultés rencontrées et décisions techniques](#11-difficultés-rencontrées-et-décisions-techniques)
12. [Roadmap](#12-roadmap)
13. [Guide pratique](#13-guide-pratique)
14. [Annexe — incohérences documentaires relevées](#14-annexe--incohérences-documentaires-relevées)

---

## 1. Vision et objectifs du projet

### 1.1 Problème traité

Lors d'un incident de production, un ingénieur SRE doit, sous pression, lire des métriques, des logs et des
traces dispersés, formuler des hypothèses, écarter les fausses pistes et choisir une action sûre. Le projet
Autonomous SRE / Incident Response vise à automatiser **l'investigation** (et, plus tard, une **remédiation
contrôlée**) par des agents, avec une exigence centrale : **chaque conclusion doit être adossée à une
preuve vérifiable**, et le système doit savoir dire « je ne sais pas ».

Un agent ne peut pas être construit ni évalué sans un système réaliste à casser et sans vérité terrain. La
roadmap commence donc par la cible, puis le générateur d'incidents, puis les agents et leur évaluation.

### 1.2 Cas d'usage

Une plateforme e-commerce miniature (catalogue, commande, paiement, stock) tourne localement sous Docker
Compose et produit de vraies métriques, de vrais logs et de vraies traces. Un simulateur injecte des pannes
bornées et réversibles (pool de connexions saturé, requêtes SQL lentes, fournisseur de paiement en panne,
latence réseau, crash en boucle, saturation CPU, pic de trafic…). Un agent reçoit un signalement d'incident
(titre, alertes, symptômes rapportés) et doit produire un diagnostic structuré, validé contre les preuves.

### 1.3 Objectifs

| Objectif | État au 2026-10-20 |
|---|---|
| Système cible réaliste et observable | **réalisé** (phase 1, commité) |
| Incidents reproductibles avec vérité terrain | **réalisé** (phase 2, non commité) |
| Investigation autonome sur les métriques | **réalisé en partie** : un seul agent (Metrics Analysis), profils v1/v2 |
| Validation déterministe des preuves | **réalisé** : validateur v1 + règles v2 |
| Évaluation hors ligne reproductible | **réalisé** : `sre_eval` (capture, rejeu, scoring, détection de fuite) |
| Évaluation indépendante de la qualité du diagnostic | **non réalisé** : un seul scénario évalué, règles réglées sur ces données |
| Investigation sur logs (Loki) et traces (Tempo) | **à faire** |
| Corrélation / RCA multi-agents, vérificateur | **à faire** |
| Remédiation avec approbation humaine | **à faire** ; aucun outil de remédiation n'existe aujourd'hui, par choix |

---

## 2. Architecture globale

### 2.1 Les trois plans

La spécification sépare trois plans ; le dépôt les matérialise ainsi :

| Plan | Contenu | Emplacement | Projet Compose |
|---|---|---|---|
| Système à diagnostiquer (SUO) | gateway, 3 services, PostgreSQL, Redis, seeder, trafic | `sandbox/` | `autonomous-sre` (`docker-compose.yml`) |
| Observabilité + plan de vérité terrain | OTel Collector, Prometheus, Loki, Tempo, Grafana, postgres-exporter ; simulateur d'incidents | `observability/`, `sandbox/simulator/` | `autonomous-sre` (profil `simulator` pour le simulateur) |
| Contrôle agentique + évaluation | orchestrateur, agent Metrics, évaluateur | `agents/` | `autonomous-sre-agents` (`agents/compose.yaml`) |

Les deux projets Compose partagent un seul réseau Docker, `sre-net`, créé par le projet principal et
déclaré `external` côté agents. **[vérifié]**

### 2.2 Schéma d'ensemble

```mermaid
flowchart TB
    subgraph suo["Système à diagnostiquer — sre-net"]
        TG["traffic-generator :8090<br/>(profil traffic)"]
        GW["api-gateway :8080"]
        ORD["order-service :8001"]
        PAY["payment-service :8002<br/>(PSP synthétique in-process)"]
        INV["inventory-service :8003"]
        PG[("PostgreSQL 16 :5432")]
        RD[("Redis 7 Streams :6379")]
    end

    subgraph gt["Plan de vérité terrain (profil simulator)"]
        SIM["incident-simulator<br/>127.0.0.1:8085, jeton bearer"]
    end

    subgraph obs["Observabilité"]
        OTEL["otel-collector :4317/:4318/:24224"]
        OTELD["otel-collector-docker"]
        PROM["Prometheus :9090<br/>rétention 7 j / 2 Go"]
        LOKI["Loki :3100<br/>rétention 7 j"]
        TEMPO["Tempo :3200<br/>rétention 48 h"]
        PGX["postgres-exporter"]
        GRAF["Grafana :3000"]
    end

    subgraph ag["Projet autonomous-sre-agents"]
        ORC["agent-orchestrator<br/>127.0.0.1:8095"]
        EVAL["agent-evaluator<br/>(profil eval, à la demande)"]
        LLM{{"LLM : offline (défaut)<br/>ou OpenAI-compatible (Groq)"}}
    end

    TG --> GW --> ORD & INV & PAY
    ORD --> INV & PAY
    ORD -->|XADD orders.events| RD -->|XREADGROUP| INV
    ORD & PAY & INV --- PG

    SIM -.->|"PUT/DELETE /internal/faults"| ORD & PAY & INV
    SIM -.->|"PUT/DELETE /control/load"| TG

    GW & ORD & PAY & INV -.->|OTLP traces| OTEL
    OTEL -.-> TEMPO
    OTEL -.->|logs Docker (driver fluentd)| LOKI
    OTELD -.->|docker_stats via docker-socket-proxy| PROM
    PROM -.->|scrape /metrics| GW & ORD & PAY & INV
    PG -.-> PGX -.-> PROM
    TEMPO -.->|remote_write service graph + span metrics| PROM
    PROM & LOKI & TEMPO --> GRAF

    ORC -->|"GET /api/v1/query_range, /alerts, /parse_query"| PROM
    ORC <-->|HTTPS| LLM
    EVAL -->|captures| PROM
    EVAL -->|"vérité terrain (SIM_TOKEN opérateur)"| SIM
```

### 2.3 Ports et rôles **[vérifié dans `docker-compose.yml` et `agents/compose.yaml`]**

| Conteneur | Port hôte | Rôle |
|---|---|---|
| `api-gateway` | 8080 | point d'entrée HTTP `/api/v1/*`, proxy explicite route par route |
| `order-service` | 8001 | commandes, saga de checkout, réconciliation, publication d'événements |
| `payment-service` | 8002 | paiements, PSP synthétique in-process |
| `inventory-service` | 8003 | catalogue, réservations de stock, consommateur Redis |
| `postgres` | 5432 | une base, un schéma et un rôle par service, rôle `sre_readonly` |
| `redis` | 6379 | flux `orders.events` et DLQ `orders.events.dlq` |
| `db-migrate` | — | migrations SQL à somme de contrôle, une seule exécution |
| `seeder` (profil `tools`) | — | jeu de données synthétique déterministe |
| `traffic-generator` (profil `traffic`) | 8090 | utilisateurs virtuels ; `/control/load` si les hooks sont actifs |
| `incident-simulator` (profil `simulator`) | 127.0.0.1:8085 | scénarios, vérité terrain |
| `tests` (profil `tools`) | — | image de tests de la sandbox |
| `otel-collector` | 4317, 4318, 24224 | traces OTLP → Tempo ; logs Docker (driver `fluentd`) → Loki |
| `otel-collector-docker` | — | stats conteneurs (`docker_stats` via `docker-socket-proxy`, lecture seule) → Prometheus (depuis le 2026-11-28) |
| `prometheus` | 9090 | métriques, règles d'enregistrement et d'alerte |
| `postgres-exporter` | — | métriques PostgreSQL |
| `loki` | 3100 | logs |
| `tempo` | 3200 | traces, metrics-generator |
| `grafana` | 3000 | tableaux de bord provisionnés |
| `agent-orchestrator` | 127.0.0.1:8095 | API d'investigation |
| `agent-tests` / `agent-live-tests` / `agent-evaluator` | — | profils `test`, `live`, `eval` |

### 2.4 Rôle de Docker Compose

Compose est l'unique outil d'exploitation : construction des images, ordre de démarrage (`depends_on` avec
conditions de santé), healthchecks, limites mémoire, volumes nommés et **profils** qui gardent hors du
démarrage par défaut tout ce qui est dangereux ou ponctuel (`tools`, `traffic`, `simulator`, `test`, `live`,
`eval`). `Makefile` et `make.ps1` ne font qu'envelopper `docker compose` ; aucun environnement Python local
n'est requis pour la sandbox.

### 2.5 Organisation du dépôt

```
docker-compose.yml, Makefile, make.ps1, .env.example   exploitation de la sandbox
sandbox/          services, bibliothèque commune sre_common, db, seed, traffic, simulator
observability/    configs Prometheus, OTel, Loki, Tempo, Grafana (+ générateur de dashboards)
tests/            unit, integration, smoke de la sandbox et du simulateur
docs/             architecture, topologie, walkthrough phase 1, simulateur, diagrammes, spécification
agents/           phase 3 : sre_agents (investigation), sre_eval (évaluation), tests, docs, compose.yaml
  eval-data/      captures, vérité terrain en cache, résultats — ignoré par git
```

### 2.6 Séparation cible / agents / évaluateur

```mermaid
flowchart LR
    subgraph A["Agents (sre_agents)"]
        a1["reçoit : IncidentInput + outils lecture seule"]
        a2["ne connaît pas : scénario, vérité terrain, simulateur"]
    end
    subgraph E["Évaluateur (sre_eval)"]
        e1["lit : captures, vérité terrain, transcriptions"]
        e2["n'utilise que des LLM offline / scriptés / enregistrés"]
    end
    subgraph S["Simulateur"]
        s1["seul détenteur de la vérité terrain<br/>API protégée par jeton"]
    end
    S -- "GET /scenarios/{id}/ground-truth" --> E
    E -- "IncidentInput + capture rejouée" --> A
    A -- "findings + transcript" --> E
```

Cette séparation est appliquée par le code et testée (§6.7, §8.2) ; elle n'est pas qu'une convention.

---

## 3. Phase 1 — Sandbox e-commerce

Commit `20bc024 feat: build Phase 1 production-like SRE sandbox` — **seul commit du dépôt [vérifié]**.
Description exhaustive : `docs/PROJECT_WALKTHROUGH.md` (sections 4 à 12). Les modifications ultérieures de
fichiers de phase 1 relèvent de la phase 2 (§10.4).

### 3.1 Services

Les quatre services FastAPI sont assemblés par la même bibliothèque `sandbox/common/sre_common`
(configuration, logs JSON structurés, métriques Prometheus, tracing OpenTelemetry, middleware de contexte,
clients HTTP avec délais et retries, pool asyncpg, health/ready, événements Redis, FaultRegistry).

| Service | Responsabilité | Points notables |
|---|---|---|
| `api-gateway` | façade publique | seules les routes déclarées sont relayées ; délais 15 s vers order, 5 s vers inventory/payment ; retries uniquement sur les appels idempotents |
| `order-service` | commandes | saga synchrone de checkout, idempotence par `Idempotency-Key`, audit `order_events`, tâches de fond (réconciliation 30 s, fulfilment 60 s, jauges 15 s) |
| `payment-service` | paiements | PSP synthétique in-process (latence, refus, timeouts, erreurs paramétrables), une tentative de retry, idempotence `order:<id>` |
| `inventory-service` | catalogue, stock | réservations sous `SELECT … FOR UPDATE` ordonné, consommateur Redis Streams, expiration des réservations orphelines |

### 3.2 PostgreSQL, Redis Streams, saga et réconciliation

* **PostgreSQL 16** : schémas `orders`, `payments`, `inventory`, un rôle par service (moindre privilège),
  `sre_readonly` pour l'exporter (et, plus tard, des agents), migrations SQL vérifiées par somme de
  contrôle. Pool asyncpg 2–10 connexions par service, délai d'acquisition 5 s.
* **Saga de checkout** (orchestrée par order-service) : vérification d'idempotence → client → réservation
  de stock (inventory, 3 s) → insertion de la commande `PENDING_PAYMENT` → paiement (payment, 8 s) →
  règlement `CONFIRMED` ou `PAYMENT_FAILED` → publication d'événement.
* **Compensation asynchrone** : réservation orpheline libérée par l'expiration (900 s) ; commande bloquée
  en `PENDING_PAYMENT` reprise par le réconciliateur, qui interroge payment-service puis marque `FAILED`
  après 900 s.
* **Redis Streams** : `orders.events` (consumer group `inventory-service`, `XACK`, `XAUTOCLAIM` après 30 s,
  DLQ `orders.events.dlq` au 5ᵉ échec). Le contexte de trace voyage dans le message (`ctx_traceparent`), le
  span consommateur est *lié* au span producteur.
* **Limite assumée** : pas d'outbox ; une panne entre commit et publication laisse une réservation à
  expirer (documenté dans le walkthrough phase 1, §21).

### 3.3 Données synthétiques

`sandbox/seed/` génère un jeu déterministe (graine `SEED`) : par défaut 5 000 clients, 3 000 produits,
20 000 commandes sur 90 jours, avec distributions réalistes et saisonnalité, sans aucune donnée personnelle.
Chargement par `COPY` dans une transaction qui **tronque d'abord les tables** ; empreinte SHA-256 du jeu
imprimée en fin de chargement.

### 3.4 Trafic, identifiants de requête et propagation de contexte

* `sandbox/traffic/traffic_generator.py` : utilisateurs virtuels qui ne parlent qu'à la gateway, parcours
  pondérés (browse 45 %, product_detail 15 %, checkout 15 %, track_order 15 %, customer_history 6 %,
  cancel 4 %), formes `steady`, `ramp-spike`, `daily`, `burst`, concurrence plafonnée (60 par défaut).
* **`X-Request-ID`** : créé ou repris par le middleware, relayé à chaque saut, présent dans chaque ligne de
  log et renvoyé au client.
* **Contexte W3C (`traceparent`)** : injecté par l'instrumentation httpx, propagé dans Redis ; chaque log
  porte `trace_id`/`span_id`.

### 3.5 Lancement, tests, critères de validation

```powershell
.\make.ps1 up            # construit et démarre la sandbox + l'observabilité (copie .env.example si besoin)
.\make.ps1 seed          # DESTRUCTIF pour les données métier : remplace le jeu de données
.\make.ps1 traffic-bg    # trafic continu (profil daily)
.\make.ps1 test          # tests unitaires (sans plateforme)
.\make.ps1 integration-test
.\make.ps1 smoke-test    # services, DB, événements, métriques, logs, traces, dashboards
```

Critères de validation de la phase 1 (smoke + intégration) : tous les services `healthy`, une commande
traverse la saga, l'événement est consommé sans DLQ, les métriques sont scrapées, les logs d'une requête
sont retrouvables dans Loki par `request_id` et `trace_id`, la trace de checkout contient les quatre
services, les spans SQL, `psp.authorize` et la publication d'événement, les dashboards sont provisionnés.

---

## 4. Phase 2 — Incident Simulator

Implémentée le 2026-09-21, **non commitée [vérifié]**. Référence : `docs/incident-simulator.md`.

### 4.1 Architecture

Deux couches, sans nouveau mécanisme d'injection parallèle :

| Couche | Emplacement | Rôle |
|---|---|---|
| Primitives de panne | `sandbox/common/sre_common/faults.py` (+ `db.py`, `http_client.py`, `payment_service/app/provider.py`, `traffic/traffic_generator.py`) | comportements bornés et validés (pydantic, `extra="forbid"`) derrière les quatre points d'accroche déjà appelés par chaque service : `inbound`, `before_db`, `outbound`, `consumer`, plus des pannes à état |
| Scénarios | `sandbox/simulator/app/{models,catalog,engine,transport,main,cli,settings}.py` | incidents déclaratifs : actions, paramètres bornés, symptômes attendus, vérité terrain, remédiations acceptables/inefficaces, critères de retour à la normale, méthode de restauration |

**FaultRegistry** : registre par service des pannes connues, avec schéma de paramètres, cycle de vie
(`on_enable`/`on_disable`) pour les pannes à état, et API `/internal/faults` (jeton bearer) **montée
seulement si `INTERNAL_ADMIN_ENABLED=true`**. Les primitives : `latency`, `error_rate`, `db_slow_query`,
`db_pool_exhaustion`, `dependency_timeout`, `consumer_stall`, `cpu_burn`, `process_crash`,
`payment_provider_degraded`, `load`.

```mermaid
sequenceDiagram
    participant Op as Opérateur / évaluateur
    participant Sim as incident-simulator
    participant Tgt as service cible (FaultRegistry)
    Op->>Sim: POST /scenarios/{id}/start (jeton)
    Sim->>Sim: validation paramètres (404 / 422 / 409)
    Sim->>Tgt: PUT /internal/faults/{fault} {params}
    alt cible injoignable ou refus
        Sim->>Tgt: rollback
        Sim-->>Op: 424 PRECONDITION_FAILED / 502 INJECTION_FAILED
    else ok
        Sim-->>Op: run {run_id, expires_at, actions}
    end
    loop réconciliateur toutes les 5 s
        Sim->>Tgt: vérifie l'action (present / missing / unreachable)
        Note over Sim: TTL expiré → restauration, action répétée → re-déclenchée,<br/>cible redémarrée → ré-injection ou cleared_externally
    end
    Op->>Sim: POST /scenarios/{id}/stop (idempotent)
    Sim->>Tgt: DELETE /internal/faults/{fault}
```

### 4.2 Les huit scénarios **[vérifié dans `catalog.py`]**

| Scénario | Injection | Cause racine (vérité terrain) | Durée par défaut | Difficulté |
|---|---|---|---|---|
| `db_pool_exhaustion` | order-service : 10 connexions retenues (`pg_sleep` en boucle) | `database_connection_pool_exhaustion` @ order-service | 300 s | medium |
| `db_slow_queries` | inventory-service : `pg_sleep(0.8)` avant `products.*` | `slow_database_queries` @ inventory-service | 300 s | easy |
| `payment_provider_outage` | payment-service : PSP en timeout à 100 % | `payment_provider_unavailable` @ PSP externe | 600 s | medium |
| `inventory_latency` | inventory-service : +3,5 s sur toutes les routes | `inventory_service_latency` | 300 s | easy |
| `network_latency` | order-service : délai sortant 3,5 s vers inventory (> délai client 3 s) | `network_latency_between_services` | 300 s | hard |
| `service_crash_loop` | payment-service : `os._exit` toutes les 45 s | `service_process_crash_loop` | 300 s (max 900 s) | medium |
| `cpu_saturation` | order-service : 2 threads en boucle | `cpu_saturation` | 300 s | medium |
| `traffic_spike` | traffic-generator : multiplicateur ×4 | `traffic_spike` @ ingress | 300 s | easy |

Les paires `inventory_latency`/`network_latency`, `db_pool_exhaustion`/`db_slow_queries`,
`service_crash_loop`/`payment_provider_outage` sont des **sosies volontaires** : symptômes proches à la
gateway, preuves discriminantes différentes. Scénarios volontairement absents (fuite mémoire, panne Redis ou
PostgreSQL, mauvais déploiement, vrai `tc netem`) : ils exigeraient un contrôle Docker ou des privilèges que
le simulateur n'a pas, par conception.

### 4.3 Durées, TTL, restauration, bornes

* Chaque exécution a un TTL : `default_duration_s` (par défaut du modèle 600 s, 300 s pour la plupart des
  scénarios), plafonné par `max_duration_s` (1 800 s par défaut du modèle, 900 s pour le crash loop), bornes
  absolues 10–3 600 s. **[vérifié dans `models.py`]**
* Bornes des paramètres : délais ≤ 30 s, ≤ 4 threads CPU, ≤ 10 connexions retenues, charge ≤ ×10 et
  ≤ 1 h ; le générateur de trafic expire lui-même son multiplicateur (second filet de sécurité).
* Restauration : `disable_faults`, `self_healing` (crash loop : on cesse de re-déclencher, Docker relance)
  ou `reset_load`. `reapply_on_restart` : une cause externe (PSP, réseau) survit au redémarrage de la cible ;
  une cause interne (pool, CPU) est réellement corrigée par un redémarrage, ce qui est enregistré comme
  `cleared_externally`.
* Au démarrage, le simulateur nettoie les pannes orphelines ; à l'arrêt il restaure tout ;
  `POST /scenarios/stop-all` et `sim-down` restaurent indépendamment de sa mémoire.
* Désactivé par défaut : `INTERNAL_ADMIN_ENABLED=false` dans `.env.example`. **État local constaté le
  2026-10-21 [vérifié]** : le `.env` local contient `INTERNAL_ADMIN_ENABLED=true` et le conteneur
  `incident-simulator` tourne ; les hooks de panne sont donc montés sur la plateforme locale (aucun
  scénario n'a été lancé pour ce document).

### 4.4 Lancer un scénario et vérifier le retour à la normale

```powershell
.\make.ps1 sim-up                                                   # active les hooks + démarre le simulateur
.\make.ps1 sim-list
.\make.ps1 sim-start -Scenario db_pool_exhaustion -SimDuration 120  # INJECTION RÉELLE dans la plateforme
.\make.ps1 sim-active                                               # ce que les cibles rapportent vraiment
.\make.ps1 sim-stop -Scenario db_pool_exhaustion
.\make.ps1 sim-down                                                 # restaure tout, désactive les hooks
```

Retour à la normale : chaque scénario porte des `recovery_criteria` (requête PromQL + condition, par ex.
`in_use < 8` et aucun timeout d'acquisition pendant 60 s pour le pool). `sim-active` montre l'état observé
des actions ; Grafana → *Incident Simulator* affiche le plan de vérité terrain et les symptômes.

### 4.5 Règle de sécurité fondamentale

**Les agents ne doivent jamais recevoir la vérité terrain.** Mesures en place :

* `/internal/*` est « silencieux » dans chaque service (pas de métrique RED, pas de log d'accès, pas de
  span) ; le simulateur tourne avec `OTEL_ENABLED=false` ; l'activation d'une panne est loguée en DEBUG.
* Restent visibles **à dessein** pour les humains et l'évaluateur : `fault_injection_active`,
  `incident_scenario_*`, `traffic_load_multiplier` et le flux de logs `service_name="incident-simulator"`.
  Côté agents, ces séries sont refusées par le garde-fou Prometheus (§6.7). **Le flux Loki du simulateur
  devra être filtré de la même façon lorsque Loki sera intégré** (§12, étape C).

---

## 5. Observabilité

### 5.1 Composants

| Composant | Version | Rôle | Configuration |
|---|---|---|---|
| OpenTelemetry Collector | contrib 0.128.0 | reçoit l'OTLP des services et les logs des services compose (driver Docker `fluentd`) ; `docker_stats` dans un second collector derrière `docker-socket-proxy` (avant le 2026-11-28 : lecture des logs JSON de **tous** les conteneurs de l'hôte et socket Docker monté) | `observability/otel/collector.yaml` |
| Prometheus | 3.4.1 | scrape 10 s, règles d'enregistrement (`service:*`, `business:*`) et d'alerte, reçoit le remote-write de Tempo ; rétention 7 j / 2 Go | `observability/prometheus/` |
| Loki | 3.5.1 | logs via OTLP, rétention 168 h | `observability/loki/loki.yaml` |
| Tempo | 2.8.1 | traces (vParquet4, stockage local), metrics-generator (service graph, span metrics) ; rétention 48 h ; limite mémoire 768 Mo | `observability/tempo/tempo.yaml` |
| Grafana | 12.0.2 | dashboards générés (`build_dashboards.py`), sources provisionnées, liens logs↔traces↔métriques | `observability/grafana/` |
| postgres-exporter | 0.17.1 | métriques PostgreSQL via `sre_readonly` | `docker-compose.yml` |

### 5.2 Corrélation des signaux

Une requête porte un `request_id` (header + logs), un `trace_id`/`span_id` (traces + logs) et produit des
métriques RED par service, route et cible. Loki retrouve les lignes d'une requête par `request_id` ou
`trace_id`, Grafana saute du log à la trace. Les métriques n'ont pas de lien direct vers les traces : les
exemplars sont configurés aux deux bouts, mais Prometheus n'est pas démarré avec `exemplar-storage`
(limite documentée dans le walkthrough phase 1, §21.3).

### 5.3 Ce qui fonctionne, ce qui a été vérifié, ce qui est défaillant

| Élément | État | Source |
|---|---|---|
| Ingestion des spans | fonctionne : `otelcol_exporter_send_failed_spans_total = 0`, `tempo_discarded_spans_total = 0` | **[historique, 2026-10-17]** |
| Lecture des métriques par l'agent | fonctionne ; 100 % des séries ré-exécutées dans ±5 % sur les captures Groq | **[historique, 2026-10-17]** |
| Conteneurs | 13 conteneurs du projet `autonomous-sre` (simulateur compris) et `agent-orchestrator` sont `Up` ; Tempo démarré à 20:40 UTC sans redémarrage ni OOM. (`docker ps` liste aussi un conteneur d'un autre projet Compose de la machine.) | **[vérifié 2026-10-20/21]** |
| Lecture des traces anciennes dans Tempo | **défaillante** (voir §5.4) | **[vérifié 2026-10-20]** |
| Tests de traces de la sandbox | utilisent `/api/traces/{id}` sur une trace créée quelques secondes plus tôt **[vérifié dans le code]** ; qu'elle soit servie par l'ingester et donc épargnée par la panne est une **déduction** | mixte |

### 5.4 État précis de Tempo

**Faits vérifiés le 2026-10-20 (lecture seule, volume monté `:ro`)**

* Volume `autonomous-sre_tempo-data` : 1,8 Go ; `blocks/single-tenant/` contient 5 281 entrées, dont
  l'index du tenant (`index.json.gz`, `index.pb.zst`) daté du **2026-09-16 11:03**.
* Exactement **trois blocs corrompus** : `5776adba-…` (16/09), `d426d2ca-…` (18/09), `7901ee91-…` (29/09).
  **Leurs quatre fichiers (`meta.json`, `data.parquet`, `index`, `bloom-0`) font 0 octet** : ils ne
  contiennent aucune trace. Aucun autre `meta.json` n'est vide, et tous les autres se terminent par `}`
  (contrôle du dernier caractère, pas une validation JSON complète).
* `tempodb_blocklist_tenant_index_errors_total` augmente à chaque cycle de lecture de la liste des blocs
  (18 erreurs pour 9 cycles depuis le démarrage) ; `tempodb_retention_deleted_total = 0` ;
  `tempodb_compaction_outstanding_blocks = 0`.
* Répartition des `meta.json` / `meta.compacted.json` non vides par date de fin : 3 866 du 14/09 au 29/09,
  766 le 17/10, 603 le 18/10, 44 le 20/10 (100 sont des `meta.compacted.json`).
* `/api/v2/traces/{id}` répond 200 même pour un identifiant inexistant (trace vide) ; `/api/traces/{id}`
  répond 404 pour un identifiant inexistant.

**Interprétation**

* **[vérifié par les métriques]** La liste des blocs du tenant ne peut pas être construite (erreurs
  d'index à chaque cycle, `tempodb_blocklist_length` non exporté).
* **[historique, 2026-10-17]** Conséquence observée alors : les anciens `trace_id` revenaient vides, seules
  les traces encore dans l'ingester (quelques minutes) étaient lisibles. Non re-testé avec un `trace_id`
  réel le 2026-10-20.
* **[hypothèse]** Les fichiers vides proviennent d'arrêts non propres pendant l'écriture des blocs.
* **[déduit de la configuration et des métriques]** Comme la rétention ne voit aucun bloc
  (`tempodb_retention_deleted_total = 0`), **rien n'a été purgé depuis le 16/09**. Dès que la liste des blocs
  sera réparée, le compacteur appliquera la rétention de 48 h et supprimera de l'ordre de 5 000 blocs (tous
  ceux qui se terminent plus de 48 h avant la réparation), **dont les traces des essais Groq du 17/10**.
  La phrase « may become readable again » de `agents/docs/tempo-recovery.md` est donc inexacte.

**Risques de la réparation** : purge massive par rétention ; pic mémoire de la compaction sous 768 Mo ;
sauvegarde proposée dans le dépôt (`$PWD/backup`, non ignoré par git) ; absence de vérification de
l'archive ; boucle de déplacement non conditionnée par la vérification ; rollback qui vide le volume ;
option B (`docker volume rm`) qui échoue tant que le conteneur arrêté existe.

**Réparation proposée (non exécutée, en attente d'autorisation)** : mettre à l'écart les trois blocs vides
dans `/data/quarantine-<date>` (même volume, hors du chemin des blocs, déplacement atomique), après une
sauvegarde vérifiée stockée hors du dépôt et une décision explicite sur la rétention. Détail et critères de
réussite : §12, étape A.

---

## 6. Phase 3 — Agents d'investigation

Développée le 2026-10-17, **non commitée [vérifié]**. Référence : `agents/README.md`.

### 6.1 Organisation de `agents/`

| Chemin | Rôle |
|---|---|
| `sre_agents/contracts/` | contrats Pydantic stricts (`extra="forbid"`) : incident, preuves, findings, spécification d'agent, budget, rapport |
| `sre_agents/runtime/runtime.py` | `AgentRuntime`, le harness d'exécution |
| `sre_agents/workflow/` | graphe LangGraph (`graph.py`), validateur v1 (`validation.py`), règles v2 (`validation_v2.py`) |
| `sre_agents/agents/metrics_analysis/` | agent, prompts versionnés, règles d'anomalies v2 |
| `sre_agents/tools/prometheus/` | client GET fixe, catalogue de requêtes, garde-fou, collecteur de preuves, familles de signaux, outils |
| `sre_agents/llm/` | interface `LLMProvider`, client OpenAI-compatible, `offline` (heuristique), `ScriptedLLM` (tests) |
| `sre_agents/api.py`, `service.py`, `store.py` | API HTTP, exécution en arrière-plan bornée, persistance des rapports (`/data`) |
| `sre_eval/` | évaluateur (§8) — jamais importé par `sre_agents` |
| `tests/` | `unit`, `integration`, `live` |
| `compose.yaml`, `Dockerfile` | projet Compose séparé ; image multi-étapes `base` / `test` / `runtime` |

### 6.2 Contrats

* `IncidentInput` : titre, `detected_at` (avec fuseau), fenêtre optionnelle (60 s à 1 h, défaut 15 min avant
  `detected_at`), alertes (`alertname`, `severity`, `service`), symptômes rapportés.
* `Evidence` : identifiant stable dérivé d'un SHA-256, `query_id` du catalogue, PromQL rendu, statut
  (`ok`, `empty`, `error`, `denied`), résumés de séries (moyenne de référence, moyenne/max/min pendant
  l'incident, ratio de variation), `raw_sha256` de la réponse brute.
* `MetricsAnalysisOutput` : `status` (`anomaly_found`, `no_anomaly`, `inconclusive`), résumé, ≤ 25
  observations (chacune cite 1 à 5 preuves), ≤ 3 hypothèses classées, services affectés, incertitudes.
* `Hypothesis` : composant (`kind`, `name`, `subsystem`, `peer`), catégorie, confiance 0–1, observations
  qui la soutiennent et qui la contredisent, vérifications de réfutation. Les hypothèses 2 et 3 sont des
  **hypothèses secondaires** ; à confiance ≤ 0,5 elles sont traitées comme exploratoires (§7.3).
* `InvestigationReport` : issue `validated`, `validated_with_warnings`, `unvalidated` ou `agent_failed`.

### 6.3 Workflow LangGraph

```mermaid
flowchart LR
    S((START)) --> I[intake]
    I --> M[investigate_metrics<br/>triage déterministe + LLM borné]
    M --> V[validate_report<br/>validateur v1 ou v2]
    V -->|"invalid, agent terminé, tentatives < 2"| M
    V -->|"sinon"| F[finalize]
    F --> E((END))
```

Le graphe ne fait que router : il n'appelle pas le LLM et ne porte aucune logique de budget. Au plus deux
exécutions de l'agent (la seconde reçoit les erreurs du validateur comme feedback), limite de récursion 12.

### 6.4 Agent Metrics Analysis

1. Le harness exécute lui-même un **outil de triage** (`triage_overview` en v1, `triage_overview_v2` en v2)
   sur tous les services, avant tout appel au LLM.
2. Les déviations sont classées par des règles déterministes ; le modèle reçoit l'incident, la fenêtre, le
   triage et son budget d'appels d'outils.
3. Le modèle choisit des **outils typés** (argument `service` parmi les quatre services applicatifs) ; il
   n'écrit jamais de PromQL.
4. Il termine par `submit_findings` (appel d'outil forcé ou sortie JSON stricte selon
   `LLM_FINAL_OUTPUT_MODE`).

Outils exposés au LLM : `get_golden_signals`, `get_route_breakdown`, `get_dependency_signals`,
`get_database_signals`, `get_runtime_signals`, `get_business_signals`, `get_service_graph`,
`get_firing_alerts`.

### 6.5 Catalogue Prometheus et triage

Chiffres obtenus en important le catalogue (`catalog.GROUPS`, `ALL_TEMPLATES`, `ALLOWED_METRICS`) le
2026-10-21 **[vérifié]** : **54 modèles de requêtes répartis en 9 groupes**, qui portent sur
**41 métriques autorisées**.

| Groupe (`catalog.GROUPS`) | Modèles | Utilisé par |
|---|---|---|
| `triage` | 5 | `triage_overview` (v1) et `triage_overview_v2` |
| `triage_v2` | 10 | `triage_overview_v2` uniquement |
| `golden` | 6 | `get_golden_signals` |
| `routes` | 3 | `get_route_breakdown` |
| `dependency` | 5 | `get_dependency_signals` |
| `database` | 8 (dont `pg.connections_utilization` et `pg.backends_by_state`) | `get_database_signals` |
| `runtime` | 7 | `get_runtime_signals` |
| `business` | 8 | `get_business_signals` |
| `service_graph` | 2 | `get_service_graph` |

`get_firing_alerts` n'utilise pas de modèle du catalogue : il interroge `/api/v1/alerts` (preuve
`alerts.firing`).

Les **groupes** (organisation des outils) ne sont pas les **familles de signaux** (indépendance et
attribution, §7.2) : `families.py` définit **14 familles**, toutes utilisées par le catalogue. Exemples de
décalage : `dep.dependency_up` est dans le groupe `dependency` mais dans la famille `health` ; les deux
requêtes `pg.*` du groupe `database` sont dans la famille `postgres`, les autres dans `db_pool` ou `db_query`.

Toutes les métriques citées existent dans le dépôt et dans Prometheus selon le test live
`test_every_catalogue_metric_exists_in_prometheus` **[historique : test non exécuté pour ce document]**.

* Triage v1 : 5 requêtes (débit, ratio 5xx, p95, scrape, readiness).
* Triage v2 : 15 requêtes (`triage` + `triage_v2`) : les 5 précédentes plus alertes, utilisation du pool,
  timeouts d'acquisition, latence SQL, erreurs et latence sortantes, CPU conteneur, redémarrages, lag
  consommateur, connexions PostgreSQL.

### 6.6 Appels d'outils, budgets, délais, validation, reprise, erreurs

`AgentRuntime` applique en code ce que le prompt demande :

| Mécanisme | Défaut | Effet |
|---|---|---|
| appels LLM | 8 | les 2 derniers réservés à la soumission forcée |
| appels d'outils | 16 | au-delà : erreur renvoyée au modèle |
| tokens cumulés entrée / sortie | 60 000 / 8 000 | au-delà de 80 % : soumission forcée |
| tokens par appel | 2 000 | |
| taille d'une requête (`AGENT_MAX_CONTEXT_TOKENS`) | 0 = aucune | résume les anciens résultats d'outils puis force la soumission |
| horloge murale / appel LLM / outil | 120 s / 30 s / 10 s | statut `timeout` |
| retries LLM | 2 | seulement pour les erreurs réessayables, avec backoff ; attente de quota > 60 s = échec immédiat |
| violations de politique | 3 | outil non autorisé, requête refusée, appel répété → `aborted_policy` |
| erreurs d'outils consécutives | 3 | soumission forcée |
| réparation de sortie | 1 | sortie hors schéma → une correction, puis `invalid_output` |

Les arguments d'outils sont validés par Pydantic ; une erreur revient au modèle sous forme de message
d'outil, jamais d'exception non gérée. Statuts finaux : `completed`, `budget_exhausted`, `timeout`,
`invalid_output`, `aborted_policy`, `failed`. **Aucun repli silencieux vers `offline`** : une panne du
fournisseur termine l'exécution en `failed` / `agent_failed`.

### 6.7 Sécurité

* **Outils** : lecture seule ; le client HTTP n'accepte que `/api/v1/query_range`, `/api/v1/alerts`,
  `/api/v1/parse_query` et `/-/ready` sur `PROMETHEUS_URL`.
* **Garde-fou PromQL** : chaque requête rendue est analysée par Prometheus lui-même (`parse_query`) ; l'AST
  doit ne contenir que des métriques autorisées, pas de regex sur `__name__`, pas de `label_replace` /
  `label_join`, aucun sélecteur pouvant viser `incident-simulator`, `traffic-generator` ou
  `agent-orchestrator`. Les séries retournées concernant ces composants ou nommées `fault_injection_*`,
  `incident_*`, `traffic_*`, `sre_agent_*` sont supprimées et comptées.
* **Configuration** : `PROMETHEUS_URL` ne peut pas viser les hôtes interdits (simulateur, Loki, Tempo,
  Grafana, services, PostgreSQL, Redis…) ; `LLM_BASE_URL` doit être en HTTPS (HTTP seulement vers
  localhost).
* **Conteneur** : uid 10001, système de fichiers racine en lecture seule, `cap_drop: ALL`,
  `no-new-privileges`, **pas de socket Docker**, port publié sur 127.0.0.1, 256 Mo.
* **Secrets** : `agents/.env` (ignoré par git) est le seul fichier d'environnement de l'orchestrateur ; le
  `.env` racine (qui contient `INTERNAL_ADMIN_TOKEN`) ne lui est jamais transmis. Clé et jeton sont des
  `SecretStr`, absents des `repr()`, logs et messages d'erreur. Parmi les services de test, seul
  `agent-live-tests` reçoit `agents/.env` ; `agent-tests` et `agent-evaluator` ne le reçoivent pas.
* **Aucune capacité de remédiation** : aucun outil d'écriture, de redémarrage ou d'exécution n'existe.
* Vérifié par `tests/unit/test_isolation.py` (imports et appels dangereux, références au simulateur hors
  listes de refus, outils en lecture seule, isolation du service Compose, `.env.example` sans secret,
  contenu de l'image).

### 6.8 Profils v1 et v2

`METRICS_PROFILE` choisit un `MetricsProfile` qui regroupe tout ce qui diffère : version de l'agent (0.1.0
/ 0.2.0), prompt (version = préfixe SHA-256 de son texte), outil de triage, construction du triage, rendu du
message, validateur. Les deux profils tournent donc sur des données identiques. Défaut du code et du
service : **v2**.

---

## 7. Metrics v1 versus Metrics v2

### 7.1 Construction du triage

| | v1 | v2 |
|---|---|---|
| Requêtes de triage | 5 (RED + santé) | 15 (RED + santé + saturation + alertes) |
| Ce que voit le modèle | toutes les preuves compactées + ≤ 15 anomalies | uniquement les anomalies (≤ 12, fortes d'abord, avec identifiant de preuve et statistiques), la liste des requêtes plates et celles sans données |
| Taille de la première requête | ≈ 3,9 k tokens | du même ordre (choix de conception : une version plus détaillée atteignait ≈ 6 k tokens et dépassait les limites de Groq) |
| Validateur | v1 | v1 + règles v2 |

### 7.2 Familles de signaux, anomalies, attribution

* **Familles** (`tools/prometheus/families.py`) : chaque métrique appartient à une famille (`http_server`,
  `http_client`, `health`, `db_pool`, `db_query`, `postgres`, `process`, `cpu`, `memory`, `events`,
  `payment_provider`, `business`, `service_graph`, `alerts`). Deux observations d'une même famille ne sont
  pas des preuves indépendantes. `health`, `alerts`, `business`, `service_graph` ne décrivent que des
  symptômes.
* **Anomalies** (`agents/metrics_analysis/anomalies.py`) : une règle par requête, résultat `flat`,
  `moderate` ou `strong`. Exemples : pool à ≥ 90 % ou moyenne ≥ 70 % et +20 points → `strong` ; timeouts
  d'acquisition apparus → `strong` ; p95 entrant ≥ 200 ms et doublé → `strong` ; alerte en état `firing` →
  `strong`, en `pending` → `moderate`. Ces règles signalent des déviations, jamais des causes.
* **Attribution** : une hypothèse qui accuse un composant doit citer une famille qui mesure ce composant
  (ex. `service/db_pool` → `db_pool` du service ; `database/db_pool` → métriques propres de PostgreSQL).

### 7.3 Règles du validateur

Validateur v1 (`workflow/validation.py`) — erreurs : `unknown_evidence`, `evidence_without_data`,
`value_mismatch` (valeur citée à plus de ±5 % de toute série citée), `unknown_observation`, `overconfident`
(confiance > 0,7 sans observations issues d'au moins deux requêtes), `inconsistent_status`, `no_findings` ;
avertissement : `no_refutation_check`.

Règles v2 (`workflow/validation_v2.py`), qui ne peuvent que rejeter ou signaler :

| Code | Gravité | Condition |
|---|---|---|
| `attribution_unsupported` | erreur si confiance > 0,5, sinon avertissement | l'hypothèse ne cite aucune métrique propre au composant accusé : une série citée de ses familles, rattachée au composant par ses labels ou sa requête, et dont l'observation reprend les valeurs (le `service` déclaré par l'observation ne compte pas) |
| `observation_scope_mismatch` | avertissement | le `service` déclaré par une observation n'est celui d'aucune des séries citées dont elle reprend les valeurs |
| `overconfident_single_family` | erreur | confiance > 0,7 avec moins de deux familles indépendantes (les alertes ne comptent pas) |
| `contradicted_by_own_metrics` | évaluée pour **toute** hypothèse de confiance > 0,5, principale ou secondaire ; erreur, sauf avertissement si l'hypothèse cite des observations contradictoires et que sa confiance est ≤ 0,7 | toutes les séries des familles d'attribution du composant, « dans son périmètre » (§7.4), ont une règle et sont plates |
| `ignored_strong_evidence` | erreur | hypothèse principale > 0,7 sur un service, ignorant une déviation forte d'une famille *ressource* du même service |
| `unaddressed_anomaly` | avertissement | déviation forte ni citée ni discutée |
| `inconsistent_confidence` | avertissement | statut `inconclusive` avec une hypothèse > 0,7 |

### 7.4 Résultats sur les six fenêtres enregistrées **[historique, 2026-10-17]**

Source : `agents/eval-data/datasets/groq-2026-10-17/results/20261017-205431/summary.md` (fichier local,
ignoré par git). Six fenêtres, **toutes du scénario `db_pool_exhaustion`**, captures reconstruites depuis la
TSDB Prometheus.

**Triage** : v1 n'a montré aucune déviation discriminante dans aucune fenêtre ; v2 montre
`triage.db_pool_utilization` dans les 6 fenêtres et `triage.db_acquire_timeouts` dans 5.

**15 exécutions LLM enregistrées (incrément 1, prompt v1)** : 9 échecs techniques (5 erreurs fournisseur,
2 timeouts, 1 quota, 1 infrastructure), 3 WRONG, 2 PARTIAL, 1 CORRECT.

| Verdict | CORRECT | PARTIAL | WRONG |
|---|---|---|---|
| validateur v1 : accepté | 1 | 2 | 2 |
| validateur v1 : rejeté | 0 | 0 | 1 |
| validateur v2 : accepté | 1 | 0 | 0 |
| validateur v2 : rejeté | 0 | 2 | 3 |

**Heuristique offline rejouée (6 fenêtres × 2 profils)** : 5 CORRECT et 1 WRONG (pass4, PostgreSQL accusé)
dans les deux profils. Issues du rapport : v1 = 5 CORRECT validés + **1 WRONG validé** ; v2 = 4 CORRECT
validés avec avertissements, 1 WRONG rejeté, **1 CORRECT rejeté** (pass5, `contradicted_by_own_metrics`).

Lecture :

* **Faux diagnostics acceptés** : v1 en accepte 3 sur 4 (2 LLM + 1 offline) ; v2 n'en accepte aucun.
* **Diagnostics PARTIAL** (bon mécanisme, PostgreSQL accusé à la place du pool d'order-service) : acceptés
  par v1, rejetés par v2 (`attribution_unsupported`) — conforme à l'intention.
* **Faux rejet** : v2 a rejeté un rapport dont le diagnostic principal est correct (pass5 offline). Cause
  établie ci-dessous.

#### Analyse du rejet de `pass5` (revue du 2026-10-21)

**Méthode.** `results.json` ne garde que les codes des règles, pas leurs messages. La fenêtre a donc été
rejouée avec le code actuel (heuristique offline, profils v1 et v2, `REPLAY_BUDGET`) dans l'image
`autonomous-sre/agent-orchestrator-tests:0.1.0`, avec `--network none`, système de fichiers en lecture seule,
sources et `eval-data` montés en lecture seule ; rien n'a été écrit. Capture `f16958c90057` (empreinte
`f63cc611804bfc28`), 0 miss, 0 fuite. Le rejeu reproduit exactement les verdicts enregistrés : v1 `valid` ;
v2 `invalid` (`contradicted_by_own_metrics` + avertissement `unaddressed_anomaly`), aux deux tentatives du
workflow, d'où l'issue `unvalidated`.

**Findings finaux (identiques aux deux tentatives).**

| Hypothèse | Composant | Confiance | Soutien | Verdict v2 |
|---|---|---|---|---|
| h1 | `service:order-service/db_pool` (**correcte**) | 0,75 | o1–o3 (base de données, saturation, erreurs d'order-service) ; ses séries propres — utilisation du pool, timeouts d'acquisition, attente de connexion — sont toutes `strong` | aucune erreur |
| h2 | `database:postgres/db_queries` | 0,55 | o4 : latence SQL par opération | pas d'erreur (sur 22 séries propres, certaines ne sont pas plates) |
| h3 | `service:api-gateway/cpu` | 0,55 | o6 : `rt.container_cpu` de `api-gateway`, ×2,5 (17 → 42, max 108), déviation `moderate` | **`contradicted_by_own_metrics`** |

Message exact : `hypothesis h3 blames service:api-gateway/cpu but its own metrics show no deviation
(['rt.process_cpu'])`.

**Chemin de la règle.** Pour h3 (confiance 0,55 > 0,5), la règle collecte les séries des familles
d'attribution de `service/cpu` (`cpu`) qui sont « dans le périmètre » d'`api-gateway`. Ce périmètre est
calculé par `anomalies.subject()`, qui renvoie `service`, sinon **`job`**, sinon `container_name`. Les séries
de CPU conteneur viennent de `docker_stats` et portent `job="docker"` et `container_name="api-gateway"` :
`subject()` renvoie donc `docker` et la série est exclue. Il ne reste que `rt.process_cpu` d'api-gateway,
plate, d'où « toutes les métriques propres sont plates » et une erreur (h3 ne cite aucune observation
contradictoire).

**Conclusion [vérifié par rejeu].** Le rejet ne vient pas de l'hypothèse correcte h1 mais d'une hypothèse
**secondaire** (h3), et la contradiction invoquée est **inexacte** : la métrique CPU conteneur d'api-gateway
dévie bien, mais la règle ne la rattache pas à api-gateway à cause de la priorité du label `job` dans
`subject()`. Deux constats en découlent :

1. Défaut de périmètre : les règles « attribution » (qui se fient au champ `service` de l'observation) et
   « contradiction » (qui se fie à `subject()`) n'utilisent pas la même définition du périmètre.
2. Choix de conception : une erreur sur une hypothèse secondaire à 0,55 suffit à invalider tout le rapport.

Non établi : si d'autres fenêtres ou scénarios sont touchés (toute série `docker_stats` porte
`job="docker"` ; à mesurer à l'étape B) ; la pertinence de h3 elle-même n'est pas jugée ici. Aucun code n'a
été modifié.

**Réserve sur les résultats enregistrés.** `agent.py`, `validation.py` et `validation_v2.py` ont été
modifiés environ 74 s après l'écriture de `results.json` (17/10, 20:54:31 → 20:55:44). Pour pass5, le
rejeu montre que les codes de verdict sont inchangés ; pour les autres fenêtres, les verdicts enregistrés
n'ont pas été re-vérifiés contre le code actuel.

#### Corrections du périmètre (2026-10-21) **[vérifié : tests unitaires et rejeu hors ligne, non committé]**

1. **Séries docker_stats** : `topology.series_subject()` (utilisé par `anomalies.subject()`) rattache une
   série `job="docker"` à son `container_name` seulement si c'est un service applicatif, sinon à aucun
   service (jamais à `docker`). `pass5` offline : v2 `valid_with_warnings`, diagnostic inchangé (CORRECT).
   En profil v2, le triage nomme désormais `payment-service` (CPU conteneur 12,6 → 29,9), qui devient
   suspect de l'heuristique offline à la place d'`api-gateway` (tri par profondeur, `MAX_SUSPECTS=2`).
2. **Constat 1 ci-dessus** : l'attribution v2 ne se fie plus au `service` de l'observation (§7.3) ; le
   périmètre d'une série vient de ses labels, sinon de l'unique composant fixé par sa requête.

Rejeu des six fenêtres après la correction 2 : 27 exécutions, aucun verdict, code, diagnostic ni usage des
preuves modifié ; les `results.json` enregistrés n'ont pas été réécrits. Le constat 2 (une hypothèse
secondaire peut invalider le rapport) reste ouvert.

### 7.5 Pourquoi ce n'est pas une validation indépendante

1. **Un seul scénario** : rien n'est mesuré sur les sept autres, ni sur un cas sans incident.
2. **Surapprentissage** : les règles v2 ont été conçues et ajustées après examen de ces mêmes six fenêtres.
3. **Le LLM n'a pas été ré-exécuté en v2** : les verdicts v2 sur les exécutions Groq sont appliqués après
   coup à des sorties produites avec le prompt et le triage v1.
4. **Échantillon minuscule** : un seul diagnostic LLM correct ; pas d'intervalle de confiance significatif.
5. **Captures reconstruites** : l'endpoint d'alertes est reconstitué depuis `ALERTS` (`activeAt` inconnu),
   les échantillons ingérés tardivement diffèrent.

---

## 8. Harness d'évaluation `sre_eval/`

Référence : `agents/docs/evaluation.md`.

### 8.1 Composants

| Module | Rôle |
|---|---|
| `capture.py` | `RecordingTransport` (enregistre les échanges Prometheus bruts, avant le garde-fou), `ReplayTransport` (les rejoue hors ligne ; une requête absente donne une erreur `replay_miss` explicite, jamais une donnée inventée), empreinte de capture |
| `sweep.py` | construit une capture en exécutant **tout le catalogue** (v1 + v2, chaque service) via le collecteur de l'agent ; `live` ou `reconstructed_from_tsdb` ; alertes reconstruites depuis `ALERTS` pour une fenêtre passée |
| `ground_truth.py` | lecture de la vérité terrain (API du simulateur avec `SIM_TOKEN`, ou cache `eval-data/ground_truth/`) ; table `EXPECTATIONS` qui traduit chaque cause racine en motifs de composants corrects / partiels et en requêtes discriminantes |
| `scoring.py` | classification technique, diagnostic, score, usage des preuves, détection de fuite |
| `trial.py`, `legacy.py` | exécution d'un essai rejoué ; import d'exécutions enregistrées (incrément 1) |
| `compare.py`, `report.py`, `cli.py` | comparaison v1/v2 et rapports `results.json` / `summary.md` |

Commandes CLI disponibles : `capture`, `import-window`, `fetch-ground-truth`, `compare`. **[vérifié dans `cli.py`]**

```mermaid
flowchart LR
    P[(Prometheus)] -->|sweep / RecordingTransport| C[capture.json.gz]
    C -->|ReplayTransport| A[agent inchangé<br/>client + garde-fou + outils]
    L[LLM offline / scripté / enregistré] --> A
    A --> T[TrialRecord]
    G[vérité terrain] --> S[scoring]
    T --> S --> R[results.json + summary.md]
    T --> K[leak check]
```

### 8.2 Frontière de sécurité

* `sre_agents` n'importe jamais `sre_eval` (scan AST) ; l'étape `runtime` du Dockerfile ne copie que
  `sre_agents` ; le service `agent-orchestrator` ne monte pas `eval-data`.
* L'évaluateur refuse les LLM hébergés (`test_evaluator_refuses_hosted_llms`) et ne reçoit pas `agents/.env`.
* **Détection de fuite** à chaque essai : tout message envoyé au modèle ou produit par lui est cherché pour
  l'identifiant de scénario, l'identifiant de cause racine, le composant de la vérité terrain et le
  vocabulaire du simulateur. Résultat sur le jeu Groq : `leak_hits: []`. **[historique]**

### 8.3 Reproductibilité

* Empreintes SHA-256 : identifiants de preuves, `raw_sha256` des réponses, empreinte de capture (clés et
  corps triés), version des prompts.
* Fidélité du rejeu mesurée en ré-exécutant les décisions d'outils enregistrées sur la capture : 100 % des
  séries dans ±5 % sur les six fenêtres. **[historique]**
* La reconstruction depuis la TSDB dépend de la rétention Prometheus de 7 jours : **les fenêtres du 17/10
  ne pourront plus être recapturées après le 24/10 environ** ; les captures déjà stockées restent utilisables.

### 8.4 Déterministe versus raisonnement d'un vrai LLM

| Mesurable hors ligne, sans LLM hébergé | Exige un vrai LLM |
|---|---|
| contenu du triage, présence des discriminants | choix des outils par le modèle |
| verdicts des validateurs sur des findings fixés | qualité du diagnostic sous v2 |
| heuristique offline de bout en bout | variance entre exécutions, coût, latence |
| fidélité du rejeu, misses, fuites | robustesse aux erreurs du fournisseur |

### 8.5 Limites actuelles du scoring

* `score()` traite `no_anomaly` comme `NO_ANOMALY_CLAIMED`, c'est-à-dire un échec : **il n'existe pas
  d'attente « aucun incident »** ; un cas témoin ne peut donc pas être noté correctement.
* `EXPECTATIONS` couvre les huit causes racines, mais seule `database_connection_pool_exhaustion` a été
  exercée.
* Seule l'hypothèse principale est notée ; les hypothèses secondaires ne le sont pas.
* Les journaux et les traces ne sont pas capturés.

---

## 9. LLM et fournisseurs

### 9.1 Intégration

`sre_agents/llm/` définit une interface `LLMProvider` et trois implémentations : `OpenAICompatProvider`
(tout endpoint compatible OpenAI ; Groq par défaut), `OfflineHeuristicLLM` (règles déterministes, sans
réseau ni clé — défaut de `LLM_PROVIDER`) et `ScriptedLLM` (tests, scripts adverses). L'évaluateur ajoute
`TranscriptReplayLLM` (`sre_eval/trial.py`), qui rejoue les tours enregistrés d'une exécution passée. La
clé n'existe que dans `agents/.env`. Aucun appel à un LLM hébergé n'a été fait pour ce document.

**Modèle recommandé — conclusion de la revue [vérifié]** : le code n'impose aucun modèle (`LLM_MODEL` vide
par défaut, obligatoire avec `openai_compat`). `agents/README.md` désigne `openai/gpt-oss-20b` comme
investigateur par défaut (seul modèle validé en `json_schema` strict) et `gpt-oss-120b` comme alternative
« not better in our runs ». Le `agents/.env` local (clés non secrètes lues : `LLM_PROVIDER=openai_compat`,
`LLM_MODEL=openai/gpt-oss-20b`, `LLM_FINAL_OUTPUT_MODE=json_schema`) est cohérent avec le README. Seul le
commentaire de `agents/.env.example` (« gpt-oss-120b recommended … gpt-oss-20b cheaper/faster fallback ») le
contredit : il est **obsolète**. Les données ne permettent pas de classer les modèles (deux et quatre
exécutions exploitables). Conséquence pratique : avec ce `.env`, toute investigation soumise à
l'orchestrateur appellerait Groq, à condition que le conteneur ait été démarré avec ce fichier (son
environnement n'a pas été inspecté, pour ne pas exposer la clé).

### 9.2 Modèles testés sur Groq **[historique, 2026-10-17]**

| Modèle | Choix d'outils | Soumission finale | Remarque |
|---|---|---|---|
| `openai/gpt-oss-120b` | un outil par tour | `400 tool_use_failed` / `output_parse_failed` intermittents | quota de 200 k tokens/jour épuisé pendant les tests |
| `openai/gpt-oss-20b` | un outil par tour | fiable en `json_schema` strict | investigateur par défaut selon `agents/README.md` |
| `qwen/qwen3.8-27b` | appels parallèles | analyse des arguments imbriqués non fiable | 1 k tokens de sortie/minute |

### 9.3 Problèmes rencontrés et traitement

| Problème | Traitement dans le code |
|---|---|
| limite de tokens par minute (8 k) | lecture des en-têtes `x-ratelimit-*`, attente de capacité (`llm_throttled`), respect de `retry-after` |
| requête plus grande que la fenêtre (413, « Request too large ») | non réessayée ; `AGENT_MAX_CONTEXT_TOKENS` résume l'historique |
| `400 tool_use_failed` / `output_parse_failed` | retry avec la raison renvoyée au modèle et une température de 0,4 |
| quota journalier (429 avec attente > 60 s) | échec immédiat, catégorie `provider_quota` |
| latence | deadline qui force la soumission tant qu'un appel tient encore ; prévoir `AGENT_TIMEOUT_S=420` à 8 k tokens/min |
| sorties invalides | sortie JSON stricte (`LLM_FINAL_OUTPUT_MODE=json_schema`), une réparation, puis `invalid_output` |

### 9.4 Consommation mesurée **[historique, 15 exécutions enregistrées]**

* Total : 270 453 tokens en entrée, 31 335 en sortie (≈ 18 k et 2 k par exécution en moyenne).
* Durée : de 88 s à 362 s par exécution ; 3 à 10 appels LLM.
* Coût monétaire : non mesuré (offre gratuite / à la demande ; les prix ne sont pas configurés, les champs
  `LLM_PRICE_*` restent à 0).
* Ces chiffres valent **uniquement** pour ces six fenêtres d'un seul scénario, ces trois modèles, le prompt
  v1 et l'offre Groq de ce jour. Ils ne se généralisent pas.

### 9.5 Rendre les fournisseurs interchangeables **[à faire, architecture envisageable]**

L'interface `LLMProvider` et la configuration par variables d'environnement permettent déjà de viser
n'importe quel endpoint compatible OpenAI (y compris un modèle local sur `http://localhost`). Il manque :
une matrice de capacités par modèle (appels parallèles, sortie stricte, taille de fenêtre, limites), le
choix automatique du mode de soumission finale, un budget exprimé en coût, et un banc de comparaison sur
des captures figées avec répétitions (§12, étape F).

---

## 10. Tests et état du dépôt

### 10.1 Suites de tests (comptes statiques des fonctions `test_*`, hors paramétrisation) **[vérifié]**

| Suite | Fichiers | Fonctions | Prérequis |
|---|---|---|---|
| Sandbox — unitaires | `tests/unit/` (5 fichiers) | 65 | aucun |
| Sandbox — intégration | `tests/integration/` (4 fichiers) | 29 | plateforme démarrée ; `test_simulator_scenarios.py` exige `sim-up` sinon il se saute |
| Sandbox — smoke | `tests/smoke/test_smoke.py` | 7 | plateforme démarrée + données |
| Agents — unitaires | `agents/tests/unit/` (12 fichiers) | 114 (dont 20 décorateurs `parametrize`) | aucun réseau, aucune clé |
| Agents — intégration | `agents/tests/integration/` (3 fichiers) | 7 | Prometheus ; l'orchestrateur et un jeton pour l'API ; se sautent sinon |
| Agents — live | `agents/tests/live/test_groq_live.py` | 9 | `LLM_LIVE_TESTS=1`, clé et modèle ; **consomme du quota** |

Le nombre de tests *collectés* est plus élevé à cause de la paramétrisation ; il n'a pas pu être recalculé
pour ce document (pytest n'est pas installé sur l'hôte).

**Exécutions pendant les sessions de documentation (2026-10-20 et 2026-10-21) [vérifié]** : aucun test
pytest, aucun test live, aucun scénario. Seuls ont été exécutés l'import du catalogue (comptage) et le rejeu
hors ligne de pass5 décrit au §7.4 — ce rejeu n'est pas un test et n'a rien écrit.

### 10.2 Résultats connus **[historique]**

* 2026-10-17 (notes de session) : sandbox, 65 unitaires et 31 intégration + smoke passent, Grafana compris.
* Avant cette documentation, l'utilisateur rapporte **267 tests qui passent en local et dans Docker** pour
  l'état courant. Ce chiffre n'a pas été revérifié ici.
* Test instable connu : `test_conflict_ttl_and_stop_all` (course dans `engine.stop()` : l'exécution quitte
  `_runs` avant que `_finish` ne l'ajoute à l'historique). Non corrigé.
* L'image `tests` copie les sources à la construction : la reconstruire avant de faire confiance aux
  résultats (`docker compose --profile tools build tests`).

### 10.3 Tests exclus et pourquoi

* Tests live Groq : exclus par défaut (coût en quota, non-déterminisme) ; ils se sautent sans
  `LLM_LIVE_TESTS=1`.
* Tests d'intégration des agents : sautés si Prometheus ou l'orchestrateur ne répondent pas.
* CI (`.github/workflows/ci.yml`) : unitaires sandbox, régénération des dashboards sans diff, intégration
  + smoke **hors** `test_simulator_scenarios.py`, puis les scénarios du simulateur dans une étape dédiée
  avec trafic. **Aucun job CI pour `agents/`** (choix de l'incrément 1 : ne pas modifier de fichier hors
  `agents/`).

### 10.4 État git **[vérifié le 2026-10-20]**

* Branche `main`, un seul commit : `20bc024` (phase 1).
* **Modifiés, non commités** (phase 2 essentiellement) : `.env.example`, `.github/workflows/ci.yml`,
  `Makefile`, `README.md`, `docker-compose.yml`, `docs/architecture.md`, `docs/service-topology.md`,
  `make.ps1`, `observability/grafana/build_dashboards.py`, `observability/prometheus/prometheus.yml`,
  `sandbox/common/sre_common/{db,faults,http_client,middleware,tracing}.py`,
  `sandbox/payment_service/app/{main,provider}.py`, `sandbox/traffic/traffic_generator.py`
  (18 fichiers, +996 / −148 lignes).
* **Non suivis** : `agents/` (phase 3, 88 fichiers non ignorés hors ce document), `docs/PROJECT_WALKTHROUGH.md`,
  `docs/incident-simulator.md`, `observability/grafana/dashboards/incident-simulator.json`,
  `sandbox/simulator/`, `tests/integration/test_simulator_scenarios.py`, `tests/unit/test_faults.py`,
  `tests/unit/test_simulator_engine.py`, et ce document.
* Ignorés à juste titre : `.env`, `agents/.env`, `agents/eval-data/`.

### 10.5 Fichiers par phase

| Phase | Créés | Modifiés |
|---|---|---|
| 1 | tout le contenu du commit `20bc024` (`sandbox/`, `observability/`, `tests/`, `docs/`, racine) | — |
| 2 | `sandbox/simulator/`, `docs/incident-simulator.md`, dashboard Incident Simulator, `tests/unit/test_faults.py`, `tests/unit/test_simulator_engine.py`, `tests/integration/test_simulator_scenarios.py` | les 18 fichiers listés en §10.4 |
| 3 | `agents/` entier (code, tests, docs, Compose, Dockerfile) | aucun fichier hors `agents/` |
| Documentation | `docs/PROJECT_WALKTHROUGH.md` (phase 1), ce document | — |

---

## 11. Difficultés rencontrées et décisions techniques

### 11.1 Erreurs de diagnostic et signaux contradictoires

* **Attribution à PostgreSQL** : pendant un épuisement du pool d'order-service, `/ready` signale
  « postgres down » et les erreurs ressemblent à une panne de base. Plusieurs modèles ont accusé
  PostgreSQL (PARTIAL). Décision : la règle `attribution_unsupported` exige les métriques propres du
  composant accusé, et `database/db_pool` exige des métriques PostgreSQL.
* **Mauvais mécanisme sur le bon service** (`request_handling`, `process`) : le triage v1 ne montrait pas le
  pool. Décision : triage v2 orienté saturation, et règle `ignored_strong_evidence`.
* **Confiance non justifiée** : règle `overconfident_single_family`.
* **Effet de bord observé** : la règle de contradiction a invalidé un rapport au diagnostic principal
  correct (pass5), à cause d'une hypothèse secondaire et d'un périmètre de séries mal résolu (`job="docker"`,
  §7.4). Toute correction devra être évaluée sur de nouvelles données (étape B), pas sur ces six fenêtres.

### 11.2 Capture, rejeu et données manquantes

* Les exécutions de l'incrément 1 n'avaient pas été capturées : les fenêtres ont été **reconstruites depuis
  la TSDB**, avec alertes reconstituées et `activeAt` inconnu.
* Un nouveau modèle de requête exige une nouvelle capture ; les manques sont comptés (`replay_miss`), jamais
  masqués.
* `RecordingTransport` retire les en-têtes de transfert pour que le rejeu soit identique.

### 11.3 Tempo et rétention

Voir §5.4. Conséquence pratique : aucune donnée de trace n'est utilisable pour l'évaluation actuelle, et la
réparation fera disparaître les traces de plus de 48 h.

### 11.4 Choix de conception et alternatives

| Choix | Alternative écartée | Raison |
|---|---|---|
| L'agent choisit des outils typés, jamais du PromQL | PromQL libre | surface d'attaque, requêtes coûteuses, fuite possible du plan de vérité terrain |
| Garde-fou par l'AST de Prometheus | expressions régulières | une regex sur du PromQL est contournable |
| Budgets appliqués par le runtime | consignes dans le prompt | un modèle n'obéit pas de façon fiable |
| Triage déterministe avant le LLM | laisser le modèle tout explorer | coût en tokens, constance, discriminants toujours montrés |
| Validateur qui rejette ou signale, sans « prouver » | score de confiance appris | vérifiable, explicable, pas de données d'entraînement |
| Projet Compose séparé pour les agents | services dans le Compose principal | isolation des secrets et des privilèges |
| Pannes injectées dans le processus | `tc netem`, contrôle Docker | aucun privilège ni socket Docker pour le simulateur |
| Aucun repli vers `offline` | repli silencieux | un rapport doit dire quel modèle l'a réellement produit |
| Sortie finale en `json_schema` strict | appel d'outil forcé | échecs répétés de Groq sur l'objet imbriqué |

---

## 12. Roadmap

```mermaid
flowchart LR
    A["A — Tempo<br/>décision + réparation sûre"] --> D["D — intégration Tempo"]
    B["B — évaluation indépendante<br/>de Metrics v2"] --> C["C — Loki contrôlé"]
    C --> E["E — corrélation, RCA, vérificateur"]
    D --> E
    E --> F["F — fournisseurs, budget,<br/>observabilité des agents,<br/>remédiation approuvée"]
```

A et B sont indépendantes ; B n'a pas besoin de Tempo.

### Étape A — Décider et sécuriser la récupération de Tempo

* **Prérequis** : décision écrite sur la rétention (accepter la purge des traces > 48 h, conservées
  seulement dans l'archive, ou relever temporairement `block_retention`) ; emplacement de sauvegarde hors du
  dépôt ; ≥ 2 Go libres ; aucun essai en cours.
* **Procédure (moins destructive)** : relevé initial des métriques → `docker compose stop -t 60 tempo` →
  archive du volume avec un chemin Windows absolu hors dépôt, puis `gzip -t`, comparaison du nombre
  d'entrées, sha256 → script `set -e` qui vérifie que les blocs vides sont exactement les trois attendus et
  que leurs quatre fichiers font 0 octet, puis les déplace dans `/data/quarantine-<date>` → contrôle de
  5 278 entrées restantes → `docker compose start tempo`.
* **Rollback** : arrêter Tempo, remettre les trois dossiers, redémarrer ; restaurer l'archive dans un
  **nouveau** volume seulement si le volume est endommagé.
* **Livrables** : `tempo-recovery.md` corrigé, journal d'exécution.
* **Critères d'acceptation** : `tenant_index_errors_total` stable pendant ≥ 3 cycles ;
  `tempodb_blocklist_length` exporté et > 0 ; `retention_errors_total` et `compaction_errors_total` à 0 ;
  pas d'OOM, `RestartCount` à 0 ; trace de plus de 10 min lisible ; `/ready` à 200 ;
  `otelcol_exporter_send_failed_spans_total` à 0 ; `tests/integration/test_observability.py` passe.

### Étape B — Évaluation indépendante de Metrics v2

* **Prérequis** : gel des fichiers évalués (sha256 de `validation_v2.py`, `anomalies.py`, `prompts.py`,
  `catalog.py`, `families.py`) ; métriques et seuils écrits avant la collecte ; autorisation d'injecter des
  scénarios.
* **Code nécessaire, sur autorisation** : attente « aucun incident » dans `ground_truth.py` / `score()` ;
  générateur figé de findings altérés ; script d'orchestration des fenêtres (le simulateur n'est pas modifié,
  seule son API est utilisée).
* **Protocole** : jeu de développement = `groq-2026-10-17` (déjà utilisé) ; jeu de test tenu à l'écart =
  8 scénarios × ≥ 3 fenêtres indépendantes (heures, durées, intensités variées) + ≥ 8 fenêtres témoins
  (sans incident, fausses alertes, hausses de trafic bénignes) ; ordre aléatoire ; retour à la normale
  confirmé entre fenêtres ; captures `live`.
* **Mesures déterministes** : présence des discriminants dans le triage par scénario ; taux de fausses
  anomalies fortes sur les témoins ; matrice accepté/rejeté × CORRECT/PARTIAL/WRONG/témoin du validateur sur
  un corpus figé (sorties offline, transcriptions enregistrées, altérations prédéfinies : composant ou
  sous-système substitué, confiance gonflée, citation retirée, série plate citée) ; faux positifs, faux
  rejets, diagnostics corrects rejetés, rejets par règle ; erreurs techniques à part ; fidélité ; zéro fuite.
* **Volet LLM (séparé, plus tard)** : ≥ 3 répétitions par fenêtre, température et budget fixes, comparaison
  v1/v2 appariée (intervalles de Wilson, test de McNemar).
* **Critère d'acceptation** : seuils pré-enregistrés ; aucune modification de règle pendant le test ; toute
  correction impose un nouveau jeu de test.

### Étape C — Intégrer Loki avec des requêtes contrôlées

* **Prérequis** : étape B terminée ; décision de lever `loki` de `FORBIDDEN_HOSTS` pour un client dédié.
* **Livrables** : catalogue LogQL fermé (pas de LogQL libre) ; client GET limité à `query_range` ; garde-fou
  qui refuse `service_name="incident-simulator"`, `agent-orchestrator`, `traffic-generator` et tout
  conteneur hors de la sandbox (le collecteur lit les logs de **tous** les conteneurs de l'hôte) ;
  filtrage des lignes contenant le vocabulaire du simulateur ; limites de lignes et d'octets ; capture et
  rejeu Loki dans `sre_eval`.
* **Tests** : test positif de fuite (une ligne du simulateur doit être refusée), rejeu identique,
  scénarios où les logs discriminent (crash loop, fournisseur de paiement).
* **Acceptation** : zéro fuite ; gain mesuré sur le jeu de test de l'étape B.

### Étape D — Intégrer Tempo après réparation

* **Prérequis** : étape A acceptée ; ≥ 48 h de fonctionnement stable.
* **Livrables** : catalogue TraceQL fermé, utilisation de `/api/v2/traces` (vérifier si une trace vide
  signifie « absente ») ; capture et rejeu des traces ; exclusion des spans hors sandbox.
* **Acceptation** : `network_latency` distingué de `inventory_latency` par l'absence de span inventory,
  mesuré sur des fenêtres nouvelles.

### Étape E — Corrélation déterministe, agent RCA et vérificateur

* **Livrables** : corrélation temporelle et topologique déterministe des preuves métriques, logs et traces ;
  agent RCA qui ne raisonne que sur des preuves citées ; vérificateur indépendant qui rejoue les citations ;
  notation des hypothèses secondaires.
* **Acceptation** : précision par scénario et taux d'abstention mesurés sur des données tenues à l'écart ;
  aucune hausse des faux acceptés.

### Étape F — Fournisseurs, budget, observabilité des agents, remédiation approuvée

* **Livrables** : matrice de capacités des modèles, banc de comparaison sur captures figées, budget en coût ;
  traces OpenTelemetry de l'orchestrateur et scraping de son `/metrics` ; remédiation limitée aux actions
  `acceptable_remediations` du catalogue, **chaque action soumise à une approbation humaine explicite**,
  journalisée, avec vérification par les `recovery_criteria`.
* **Acceptation** : aucune action sans approbation ; actions inefficaces correctement refusées ; retour à la
  normale vérifié par les critères du scénario.

---

## 13. Guide pratique

### 13.1 Prérequis

* Windows 10/11 avec Docker Desktop (moteur WSL2), Docker Compose v2 ; machine visée : 4 vCPU / 8 Go.
* PowerShell (`make.ps1`) ou GNU make + Git Bash (`Makefile`). Python et pytest ne sont **pas** nécessaires
  sur l'hôte : tout passe par des conteneurs.
* Espace disque : le disque C: était rempli à 91 % le 2026-10-20 ; à surveiller.

### 13.2 Variables d'environnement (noms seulement, aucune valeur secrète)

`.env` (racine, copié de `.env.example`, ignoré par git) :

| Groupe | Variables |
|---|---|
| PostgreSQL | `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `ORDERS_DB_PASSWORD`, `PAYMENTS_DB_PASSWORD`, `INVENTORY_DB_PASSWORD`, `READONLY_DB_PASSWORD` |
| Grafana | `GRAFANA_ADMIN_USER`, `GRAFANA_ADMIN_PASSWORD` |
| Simulateur | `INTERNAL_ADMIN_ENABLED` (false par défaut), `INTERNAL_ADMIN_TOKEN` (secret) |
| Données | `SEED`, `SEED_CUSTOMERS`, `SEED_PRODUCTS`, `SEED_ORDERS`, `SEED_HISTORY_DAYS` |
| Trafic | `TRAFFIC_RPS`, `TRAFFIC_DURATION`, `TRAFFIC_SCENARIO`, `TRAFFIC_MAX_CONCURRENCY` |
| Ports | `GATEWAY_PORT`, `ORDER_PORT`, `PAYMENT_PORT`, `INVENTORY_PORT`, `POSTGRES_PORT`, `REDIS_PORT`, `PROMETHEUS_PORT`, `GRAFANA_PORT`, `LOKI_PORT`, `TEMPO_PORT`, `SIMULATOR_PORT` |

`agents/.env` (copié de `agents/.env.example`, ignoré par git) :

| Groupe | Variables |
|---|---|
| API | `ORCHESTRATOR_API_TOKEN` (secret, obligatoire), `ORCHESTRATOR_PORT`, `LOG_LEVEL` |
| LLM | `LLM_PROVIDER` (`offline` par défaut), `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` (secret), `LLM_TEMPERATURE`, `LLM_REASONING_EFFORT`, `LLM_FINAL_OUTPUT_MODE`, `LLM_PRICE_INPUT_PER_MTOK`, `LLM_PRICE_OUTPUT_PER_MTOK` |
| Agent | `METRICS_PROFILE` (`v2` par défaut) |
| Budgets | `AGENT_MAX_LLM_CALLS`, `AGENT_MAX_TOOL_CALLS`, `AGENT_MAX_INPUT_TOKENS`, `AGENT_MAX_OUTPUT_TOKENS`, `AGENT_MAX_TOKENS_PER_CALL`, `AGENT_TIMEOUT_S`, `AGENT_LLM_CALL_TIMEOUT_S`, `AGENT_TOOL_TIMEOUT_S`, `AGENT_MAX_LLM_RETRIES`, `AGENT_MAX_CONTEXT_TOKENS`, `MAX_CONCURRENT_INVESTIGATIONS` |
| Prometheus | `PROM_QUERY_TIMEOUT_S`, `PROM_MAX_SERIES`, `PROM_MAX_POINTS`, `PROM_MIN_STEP_S` |

`SIM_TOKEN` n'est dans aucun fichier : l'opérateur le passe explicitement à l'évaluateur.

### 13.3 Commandes disponibles

Cibles de `make.ps1` **[vérifié]** : `up`, `down`, `restart`, `build`, `ps`, `logs [-Service]`, `seed`,
`traffic [-Rps -Duration -Scenario]`, `traffic-bg`, `traffic-stop`, `test`, `integration-test`,
`smoke-test`, `clean`, `reset`, `urls`, `sim-up`, `sim-down`, `sim-list`, `sim-active`,
`sim-start -Scenario <id> [-SimDuration <s>] [-SimParams "k=v"]`, `sim-stop -Scenario <id>`, `sim-stop-all`.
Le `Makefile` expose les mêmes cibles (`SCENARIO=`, `SIM_DURATION=`, `SIM_PARAMS=`).

Agents (depuis la racine du dépôt) :

```powershell
Copy-Item agents\.env.example agents\.env      # puis renseigner ORCHESTRATOR_API_TOKEN (et le LLM si voulu)
docker compose -f agents/compose.yaml up -d --build
Invoke-RestMethod http://localhost:8095/ready
docker compose -f agents/compose.yaml --profile test run --rm agent-tests pytest -q tests/unit
docker compose -f agents/compose.yaml --profile test run --rm agent-tests          # unit + intégration
docker compose -f agents/compose.yaml down
```

Évaluation hors ligne :

```powershell
docker compose -f agents/compose.yaml --profile eval run --rm agent-evaluator compare --dataset /app/eval-data/datasets/groq-2026-10-17
```

### 13.4 Procédure type

1. **Démarrer** : `.\make.ps1 up`, puis `.\make.ps1 ps` jusqu'à ce que tout soit `healthy`.
2. **Données** (première fois) : `.\make.ps1 seed`.
3. **Trafic** : `.\make.ps1 traffic-bg`.
4. **Vérifier** : `.\make.ps1 smoke-test` ; Grafana sur http://localhost:3000.
5. **Scénario** (si autorisé) : `.\make.ps1 sim-up`, **puis redémarrer le trafic** (`traffic-stop`,
   `traffic-bg`) pour qu'il lise `INTERNAL_ADMIN_ENABLED=true` (indispensable pour `traffic_spike`), puis
   `sim-start`, observation, `sim-stop`, `sim-active` pour confirmer, et vérification des critères de retour
   à la normale dans Grafana.
6. **Arrêter** : `.\make.ps1 sim-down` puis `.\make.ps1 down` (les volumes sont conservés).

### 13.5 Dépannage des problèmes connus

| Symptôme | Cause / action |
|---|---|
| `traffic_spike` → 424 ou 502 | générateur arrêté ou démarré avant `sim-up` : le redémarrer après `sim-up` |
| tests de la sandbox qui ne reflètent pas le code | reconstruire l'image `tests` (`docker compose --profile tools build tests`) |
| `test_conflict_ttl_and_stop_all` échoue par intermittence | course connue dans `engine.stop()` ; relancer, ne pas en conclure une régression |
| Git Bash transforme les chemins de conteneur | préfixer `MSYS_NO_PATHCONV=1` |
| `make.ps1` échoue dans un hôte non interactif sur des sorties stderr de `docker` **[historique, observé dans l'outillage de l'assistant]** | lancer directement les commandes `docker compose` équivalentes |
| trace ancienne vide dans Tempo | panne de la liste des blocs (§5.4) ; ne pas tenter de réparation sans l'étape A |
| exécution Groq en `provider_quota` | quota journalier épuisé : attendre la réinitialisation, ne pas boucler |
| `/ready` de Tempo à 503 juste après un démarrage | attente de démarrage de l'ingester ; revérifier quelques minutes après (observé puis revenu à 200 le 2026-10-20) |

### 13.6 Commandes destructrices ou soumises à approbation

| Commande | Effet | Approbation |
|---|---|---|
| `.\make.ps1 clean` / `reset` | `down -v` : **supprime tous les volumes** (PostgreSQL, Prometheus, Loki, Tempo, Grafana) ; `reset` recharge ensuite les données | explicite |
| `.\make.ps1 seed` | tronque et remplace les données métier | explicite |
| `sim-up`, `sim-start`, `sim-stop-all`, `sim-down` | modifient `.env`, recréent des services, injectent des pannes réelles | explicite |
| toute étape de `agents/docs/tempo-recovery.md` | arrêt de Tempo, déplacement de blocs, purge par rétention | explicite (étape A) |
| `docker volume rm …` | perte définitive | explicite, jamais par défaut |
| `agent-live-tests`, `LLM_PROVIDER=openai_compat` | appels à un LLM hébergé, consommation de quota | explicite |
| `git commit` / `git push` | publication du travail | sur demande uniquement |

---

## 14. Annexe — incohérences documentaires relevées

Relevées lors de la rédaction et de la revue ; **aucune n'a été corrigée** dans les fichiers concernés
(hors du périmètre de ces tâches).

| Où | Incohérence |
|---|---|
| `agents/docs/tempo-recovery.md` | annonce que les traces du 17/10 pourraient redevenir lisibles (faux à cause de la rétention de 48 h) ; surestime la perte (les trois blocs sont vides) ; sauvegarde dans le dépôt ; commande de l'option B qui échoue ; chiffre de 4 189 blocs non compactés non cohérent avec la métrique actuelle (0) |
| `agents/README.md`, section « Not in this increment » | indique « no evaluation harness » alors que `sre_eval/` existe |
| `agents/.env.example` vs `agents/README.md` | **confirmée** : le commentaire de `.env.example` recommande `openai/gpt-oss-120b`, alors que le README et le `agents/.env` local retiennent `openai/gpt-oss-20b` ; le commentaire est obsolète (§9.1) |
| `sre_agents/agents/metrics_analysis/anomalies.py::subject()` (code, pas documentation) | la priorité `service` > `job` > `container_name` rattache les séries `docker_stats` à `docker` ; cause du faux rejet de pass5 (§7.4). Signalé, non corrigé |
| `docs/incident-simulator.md`, tests de la sandbox | utilisent `/api/traces/{id}` ; `tempo-recovery.md` affirme que Tempo 2.8 y répond 404 même pour des traces lisibles — non tranché |
| `docs/PROJECT_WALKTHROUGH.md` | décrit la phase 1 seule et affirme que le simulateur n'existe pas (exact pour le commit `20bc024`, dépassé pour l'arbre de travail) |
