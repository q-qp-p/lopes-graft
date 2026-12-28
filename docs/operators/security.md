# Security Architecture & Best Practices

> **Operational Security Blueprint for Graft Detection-as-Code**  
> **Guiding Principle:** Zero Static Keys, Cryptographic Identity Federation, and Quarantined Evaluation

---

## 1. Overview & Security Tenets

Graft treats Detection-as-Code (DaC) automation as a privileged operational system. Because detection rules dictate alerts and SOC triage queues, the pipeline must enforce strict security controls:

- **Zero Static Credentials:** No long-lived static API keys or service account private key files (`.json`) are ever downloaded, stored on developer workstations, or uploaded to CI/CD secret stores.
- **Cryptographic Identity Federation:** Headless CI/CD runners authenticate via GitHub Actions OpenID Connect (OIDC) federated token exchange (e.g., Google Cloud Workload Identity Federation).
- **Least-Privilege Authorization:** Automation identities carry only the minimum IAM permissions required for rule verification and synchronization.
- **Quarantined Synthetic Replay:** Replay test fixtures run in dedicated staging infrastructure or under non-alerting quarantine to guarantee zero production triage pollution.
- **Tamper-Evident GitOps Audit Trail:** All dataset changes, rule modifications, status transitions, and vendor-managed exclusions are immutably recorded in Git commits and verified via cloud/SIEM audit logs.

---

## 2. Authentication Architecture: OIDC Identity Federation

Graft enforces short-lived **OpenID Connect (OIDC) Identity Federation** for automated CI/CD pipelines, eliminating long-lived static credentials.

### OIDC Token Exchange Flow

```mermaid
sequenceDiagram
    autonumber
    participant GHA as GitHub Actions Runner
    participant GH_OIDC as GitHub OIDC Provider
    participant STS as Cloud Security Token Service (STS)
    participant IAM as Cloud IAM / Token Service
    participant SIEM as Target SIEM REST API

    GHA->>GH_OIDC: 1. Request signed OIDC JWT token
    GH_OIDC-->>GHA: 2. Return JWT with claims (repository, actor, sha)
    GHA->>STS: 3. Exchange JWT for federated STS token
    Note over STS: 4. Verify OIDC signature & attribute condition<br/>(assertion.repository == 'lopes/graft')
    STS-->>GHA: 5. Return short-lived federated token
    GHA->>IAM: 6. Assume automation identity via impersonation
    IAM-->>GHA: 7. Return short-lived access token
    GHA->>SIEM: 8. Invoke SIEM API (verify, test, diff, or apply)
```

### Cryptographic Attribute Pinning
Cloud OIDC providers must be provisioned with strict attribute conditions pinning token exchange to the repository claim:

```text
assertion.repository == '<owner>/<repo>'
```

This ensures:
- Only workflows running inside the authoritative repository can exchange tokens.
- Even if an attacker learns your identity provider resource path, requests originating from forks or unauthorized repositories are rejected by the cloud Security Token Service at the cryptographic level.

---

## 3. Fork Security & Public Repository Isolation

When operating Graft as an open-source or public repository, external contributors will fork the codebase and open pull requests. Graft enforces strict boundary isolation:

```mermaid
flowchart TD
    PR["<b>Pull Request Opened</b>"]
    IS_FORK{"Originating from Fork?"}
    
    FORK_FLOW["<b>Public Contributor Fork</b><br/>• GitHub blocks repository secrets<br/>• Cloud gates skipped<br/>• Zero SIEM API access<br/>• Runs fast offline linters only"]
    
    TRUSTED_FLOW["<b>Internal Branch / Core Maintainer</b><br/>• Secrets available<br/>• Authenticates via OIDC Federation<br/>• Compiler dry-run pre-merge check<br/>• Staging replay test harness"]

    PR --> IS_FORK
    IS_FORK -- Yes --> FORK_FLOW
    IS_FORK -- No --> TRUSTED_FLOW
```

### Built-in Defenses
1. **GitHub Secrets Masking:** Pull requests originating from forks do not have access to repository secrets.
2. **Workflow Guard:** The cloud verification job explicitly declares:
   ```yaml
   if: github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.user.id != 49699333 && github.actor_id != '49699333'
   ```
   External PRs and automated dependency bump PRs automatically skip cloud interactions and execute only offline quality gates (`ruff`, `mypy`, `pytest`, `graft lint`).
3. **Read-Only PR Gates:** Even on internal branches, PR gates perform only read-only syntax dry runs (`graft <engine> verify`), scoped diff plans (`graft <engine> diff`), or quarantined staging replay tests (`graft <engine> test`). Live production rule changes are applied exclusively upon merge to `main`.

---

## 4. Local Developer Identity & Impersonation

Local engineers never possess static private keys. Instead, engine adapters resolve short-lived tokens on demand by impersonating the automation identity via the platform CLI or accepting an ephemeral bearer token override (`GRAFT_<ENGINE>_TOKEN`):

```mermaid
flowchart LR
    DEV["Developer Workstation<br/>(Interactive SSO Login)"]
    SA["Automation Identity<br/>(Deployer Principal)"]
    API["Target SIEM REST API"]

    DEV -- "Short-Lived Impersonation" --> SA
    SA -- "Least-Privilege SIEM Role" --> API
```

For Google SecOps (`secops`) local `gcloud` impersonation setup and token fallback options, see **[Authentication Architecture in the Google SecOps Guide](../../src/graft/engines/secops/docs/README.md#6-authentication-architecture-github-actions-cicd-vs-local-workstation)**.

---

## 5. Least-Privilege IAM Model

Graft separates privileges across three distinct principal tiers:

| Principal Tier | Scope | Responsibility & Justification |
| :--- | :--- | :--- |
| **Automation Identity** | SIEM Tenant / Project level | Granted least-privilege editor permissions on the target SIEM (e.g., `roles/chronicle.editor` in Google SecOps) to verify rule syntax, synchronize datasets and custom rules, and manage vendor-curated deployments and exclusions. |
| **Local Developer** | Automation Identity level | Granted token-creator / impersonation rights on the automation identity (never direct SIEM admin rights on personal accounts), ensuring all actions are auditable and short-lived. |
| **CI/CD OIDC Principal** | Automation Identity level | Authorizes the repository-pinned OIDC federation principal to assume the automation identity during CI/CD runs. |

### Engine-Specific Identity Caveat: Google Threat Intelligence (`gti`)
Unlike cloud SIEMs with IAM service accounts (such as Google SecOps), Google Threat Intelligence authenticates via an API key (`x-apikey`) tied to a **GTI User Account** inside an Organization / Group. Always provision a **dedicated non-admin GTI user account** exclusively for Graft (`GRAFT_GTI_FILTER="owner:self"` default) so human analysts' personal Livehunt rulesets and Retrohunt jobs never overlap with Graft's state. **Never grant Group Administrator privileges to the Graft user account**, as a Group Admin can modify or delete any colleague's rulesets across the entire organization; additionally, [`GTIDeployerAdapter`](../../src/graft/engines/gti/deployer.py) explicitly verifies `relationships.owner.data.id == current_user_id` so colleague rulesets with Group Edit access (`relationships.editors`) enabled are never modified or flagged as untracked drift. See **[GTI Permissions & Least-Privilege Crash Course](../../src/graft/engines/gti/docs/README.md#2-environment-configuration-least-privilege-account--gti-permissions)** for details.

---

## 6. Secrets & Environment Isolation

Graft enforces strict separation between core settings, engine credentials, sensitive secrets, and non-sensitive variables:

- **Local Workstations (`.env` and `src/graft/engines/<engine>/.env`):**
  - Both root `.env` (core platform settings, templated in [`.env.example`](../../.env.example)) and engine-scoped `src/graft/engines/<engine>/.env` files (engine credentials, templated in `src/graft/engines/<engine>/.env.example`) are strictly listed in `.gitignore`.
  - At CLI startup, `load_env_file()` loads root `.env` and `src/graft/engines/*/.env` without overriding variables already exported in the process environment.
  - Graft's test suite includes an automated test fixture (`_isolate_local_env_file` in `tests/conftest.py`) guaranteeing developer `.env` files never contaminate offline unit test runs.
- **GitHub Repository Settings:**
  - **Secrets (`${{ secrets.* }}`):** Sensitive identifiers whose disclosure facilitates enumeration (federation provider paths, service account emails, or tokens).
  - **Variables (`${{ vars.* }}`):** Non-sensitive tenant routing coordinates (`GRAFT_<ENGINE>_PROD_*`, `GRAFT_<ENGINE>_STAGING_*`).

---

## 7. Audit Logging & Telemetry Monitoring

To detect unauthorized drift, compromised credentials, or anomalous deployments, monitor audit logs across both your cloud/SIEM provider and Graft's CLI output:

### Cloud & SIEM Audit Logs
Every OIDC token exchange, service account impersonation event, and SIEM API mutation (dataset updates, rule creations/updates, and managed exclusions) is recorded in your cloud provider's audit log stream. For ready-to-use Google Cloud Audit Logging queries covering Google SecOps, see **[Section 12 of the Google SecOps Guide](../../src/graft/engines/secops/docs/README.md#12-google-cloud-audit-logging--security-telemetry)**.

### Graft Platform Logging
Graft provides structured console and diagnostic logging:
- Controlled via CLI verbosity flags: `-v` / `--verbose` (`DEBUG`), default (`INFO`), and `-q` / `--quiet` (`WARNING`).
- Emits UTC ISO-8601 timestamps (`YYYY-MM-DDTHH:MM:SSZ`) for direct correlation with SIEM and CI audit trails.
- CLI commands support `--json` output for automated piping into security telemetry pipelines.
- Replay test runs enforce a strict production tenant guard, refusing to inject synthetic events when staging coordinates are missing or match production.

---

## 8. Supply-Chain Security & Mechanical AST Enforcement

Because a Detection-as-Code platform executes inside privileged CI/CD runners with permissions to modify SIEM detection rules and exclusions, third-party dependency sprawl is a direct supply-chain risk. Every unnecessary package added to a deployment tool expands its CVE exposure and transitive dependency tree.

Graft mitigates supply-chain and architectural tampering through three automated code-level defenses:

1. **Stdlib-First Runtime (`urllib.request`, `argparse`, `dataclasses`):**
   - All HTTP REST communication, CLI routing, retry backoff, and domain modeling use Python >= 3.13 standard libraries. Graft avoids heavy cloud SDKs or third-party HTTP/CLI frameworks in production code (`src/graft/`), keeping the runtime dependency footprint locked to the minimal set declared in [`pyproject.toml`](../../pyproject.toml).
2. **AST Static Import Gate ([`test_architecture_layers.py`](../../tests/unit/core/test_architecture_layers.py)):**
   - Rather than relying on manual code review, Graft uses Python's built-in **Abstract Syntax Tree (`ast`)** parser during every `pytest` run to inspect all `import` and `from ... import` nodes across `src/graft/`.
   - **Unauthorized Dependency Blocking:** Any import of a package outside Python's `sys.stdlib_module_names` and the approved runtime list fails CI immediately.
   - **Network & Layer Isolation:** The AST gate forbids the Driving Core (`src/graft/core/`) from importing HTTP clients (`urllib.request`, `http.client`, `socket`) or engine adapters (`graft.engines.*`), guaranteeing that offline commands (`graft lint`, `graft export`, `graft <engine> render`) cannot make unexpected outbound network calls.
3. **Adversarial Input & Leak Prevention Gates ([`test_adversarial_inputs.py`](../../tests/unit/core/test_adversarial_inputs.py) & [`test_documentation_integrity.py`](../../tests/unit/core/test_documentation_integrity.py)):**
   - YAML parsers strictly use `yaml.safe_load()` (never `yaml.load()`, preventing arbitrary Python object deserialization) and wrap decoding/schema failures into typed domain exceptions.
   - Automated repository scans block accidental commits of local workstation paths, internal hostnames, or corporate email identifiers.

For full implementation details on the AST boundary tests, schema completeness gates, and Test-Driven Development (TDD) workflow, see **[Engineering Standards & Quality Gates](../developers/quality_and_standards.md)**.
