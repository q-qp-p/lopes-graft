# Google SecOps Environment Setup & CLI Provisioning Guide

This guide is a CLI-driven runbook to prepare Google Cloud Platform (GCP) and Google SecOps (formerly Chronicle) for Graft. Follow these instructions to provision service accounts, configure Workload Identity Federation (WIF) for GitHub Actions, verify permissions with an automated compiler dry-run, and generate all required `.env` and GitHub Actions variables.

---

## 1. Overview & Operator Pre-Flight Summary

Before running any commands, review the infrastructure components that will be provisioned in your GCP project:

### What Will Be Created & Configured

| Component / Resource | Resource Identifier | Purpose & Operational Rationale |
| :--- | :--- | :--- |
| **Chronicle API** | `chronicle.googleapis.com` | Enables programmatic access to rule verification (`:verifyRuleText`), CRUD deployment, curated ruleset management, and synthetic UDM ingestion. |
| **IAM Credentials API** | `iamcredentials.googleapis.com` | Generates short-lived OAuth2 tokens and authorizes service account impersonation without downloading static keys. |
| **Automation Identity** | Service Account: `graft-secops-deployer` | Dedicated identity with `roles/chronicle.editor` granting least-privilege permissions to manage rules and inject test replay events. |
| **Developer Impersonation** | IAM Policy: `roles/iam.serviceAccountTokenCreator` | Permits authorized engineers to impersonate `graft-secops-deployer` locally via `gcloud`, keeping workstations free of static JSON credential files. |
| **Workload Identity Pool** | `graft-pool` | Establishes a trust boundary within GCP for external OpenID Connect (OIDC) authentication. |
| **GitHub OIDC Provider** | `graft-gh-provider` | Exchanges GitHub Actions runner tokens for temporary GCP access tokens, scoped strictly to the `<owner>/<repo>` repository. |
| **Pre-Flight Dry Run** | Non-destructive API test | Submits a lightweight dummy rule to `:verifyRuleText` to prove credentials and routing work before saving. |
| **Environment Export** | `.env` and `gh` CLI commands | Emits copy-pasteable configuration blocks for local CLI development and automated GitHub Actions secret registration. |

### What Graft Commands & Deploys in Google SecOps

| Artifact / Capability | Supported in `secops`? | How Graft Handles It |
| :--- | :---: | :--- |
| **Custom YARA-L 2.0 Rules** (`rulesets/secops/custom/*.yaml`) | **Yes** (`custom_rules: true`) | Synchronized via `graft secops diff`, `apply`, and `pull` against Chronicle `v1` `/rules` and `/rules/{id}/deployment`. Synthesizes Graft `meta:` attribution (`id`, `description`, `owners`, `mitre_tactic`, `mitre_technique`, `tags`) into YARA-L 2.0 and reconciles rule revisions in-place without resetting detection history. |
| **Reusable String Datasets** (`datasets/<name>.yaml`) | **Yes** (`datasets: true`) | Synchronized to Google SecOps **Data Tables** (`v1` `/dataTables`, single `STRING` column named `value`) via `SecOpsDatasetAdapter` before custom rules run. Referenced in YARA-L 2.0 as `%<name>.value`; expired `ttl:YYYY-MM-DD` entries are filtered automatically in UTC and archived datasets clear remote rows to `0`. |
| **Vendor-Managed Curated Rule Sets & Exclusions** (`rulesets/secops/managed/`) | **Yes** (`managed_rules: true`) | Synchronizes GCTI Curated Rule Set deployments (`PRECISE` / `BROAD` `enabled` & `alerting`) and `findingsRefinements` detection exclusions from `rulesets/secops/managed/index.yaml`, plus optional 4-block rule registrations (`managed/<rule>.yaml`) for MITRE ATT&CK coverage and runbooks. |
| **Server-Side Syntax Verification & Quarantined Replay** (`verify` / `test`) | **Yes** (`syntax_verification: true`, `replay_testing: true`) | `graft secops verify` validates YARA-L 2.0 syntax via Chronicle `:verifyRuleText` (with automatic placeholder substitution for new local datasets). `graft secops test` pre-syncs referenced datasets to Staging and evaluates synthetic UDM test vectors in quarantine. |

### Architectural Topologies

Graft supports two operational topologies:

- **Enterprise Dual-Tenant Topology (Recommended):**
  - **Staging Tenant (CI / Replay Quarantine):** A dedicated, physically isolated Google SecOps instance used by GitHub Actions PR workflows and local developers to dry-run YARA-L rules (`verifyRuleText`) and execute dynamic replay tests with synthetic UDM events without alert contamination.
  - **Production Tenant:** The live operational SOC instance where validated custom rules and managed curated configurations are synchronized upon merge to `main`.
- **Single-Tenant Lab Topology (Sandboxes & Personal Research):**
  - Staging and Production point to the same SecOps instance. Quarantine safeguards ensure test rules do not produce live SOC alerts during replay evaluation.

```mermaid
flowchart TD
    CICD["<b>Graft CI/CD Pipeline</b>"]
    PR["<b>Pull Request (PR Gate)</b>"]
    MAIN["<b>Mainline Merge (main)</b>"]
    STAGING["<b>Staging SecOps Tenant</b><br/>• verifyRuleText Pre-Merge Dry Run<br/>• Quarantined Replay Test Harness<br/>• Zero Production Alert Contamination"]
    PROD["<b>Production SecOps Tenant</b><br/>• Synchronize Custom Rules<br/>• Apply Managed Toggles & Exclusions<br/>• Active SOC Operations Queue"]

    CICD --> PR
    CICD --> MAIN
    PR --> STAGING
    MAIN --> PROD
```

---

## 2. CLI Provisioning & Setup (Step-by-Step)

### Step 1: Obtain Tenant Coordinates from SecOps Web UI (One-Time)

Before opening the GCP Console / Cloud Shell, grab your tenant coordinates from Google SecOps:

1. Open the Google SecOps Web UI (`https://<TENANT>.backstory.chronicle.security/`).
2. Navigate to **Settings** (gear icon) > **SIEM Settings** > **Organization Details**.
3. Record:
   - **Region:** e.g. `us`, `europe-west3`
   - **Customer ID:** UUID format, e.g. `11111111-2222-3333-4444-555555555555`

---

### Step 2: Define All Variables in Cloud Shell

Now switch to Cloud Shell. Export all variables together at the beginning so all subsequent commands execute without leaving Cloud Shell:

```bash
export TARGET_ENV="prod" # or "staging"
export TARGET_ENV_UPPER="$(echo ${TARGET_ENV} | tr '[:lower:]' '[:upper:]')"
export PROJECT_ID="$(gcloud config get-value project)"
export SECOPS_LOCATION="<PASTE_REGION_HERE>"        # Region from SecOps Organization Details
export INSTANCE_ID="<PASTE_CUSTOMER_ID_UUID_HERE>"  # Customer ID UUID from SecOps Organization Details
export REPO_SLUG="<PASTE_REPO_SLUG_HERE>"           # Your GitHub Graft fork
export SA_NAME="graft-secops-deployer"
export SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
export POOL_NAME="graft-pool"
export PROVIDER_NAME="graft-gh-provider"
```

---

### Step 3: Enable Required GCP APIs

```bash
gcloud services enable \
  chronicle.googleapis.com \
  iamcredentials.googleapis.com \
  --project="${PROJECT_ID}"
```

---

### Step 4: Create Service Account & Grant IAM Permissions

```bash
# 1. Create the automation Service Account
gcloud iam service-accounts create "${SA_NAME}" \
  --project="${PROJECT_ID}" \
  --display-name="Graft SecOps Deployer (${TARGET_ENV})" \
  --description="Detection-as-Code automation identity for Graft"

# 2. Grant least-privilege Chronicle Editor role
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/chronicle.editor"

# 3. Authorize local developer impersonation (for local CLI testing)
gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
  --project="${PROJECT_ID}" \
  --member="user:$(gcloud config get-value account)" \
  --role="roles/iam.serviceAccountTokenCreator"
```

---

### Step 5: Configure Workload Identity Federation (WIF) for GitHub Actions

```bash
# 1. Create Workload Identity Pool
gcloud iam workload-identity-pools create "${POOL_NAME}" \
  --project="${PROJECT_ID}" \
  --location="global" \
  --display-name="Graft CI/CD Pool"

# 2. Create GitHub OIDC Provider (enforcing repository attribute-condition)
gcloud iam workload-identity-pools providers create-oidc "${PROVIDER_NAME}" \
  --project="${PROJECT_ID}" \
  --location="global" \
  --workload-identity-pool="${POOL_NAME}" \
  --display-name="Graft GitHub Actions Provider" \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.actor=assertion.actor,attribute.repository=assertion.repository,attribute.repository_owner=assertion.repository_owner" \
  --attribute-condition="assertion.repository == '${REPO_SLUG}'"

# 3. Retrieve numeric Project Number
PROJECT_NUMBER="$(gcloud projects describe ${PROJECT_ID} --format='value(projectNumber)')"

# 4. Authorize repository to impersonate the Service Account
gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
  --project="${PROJECT_ID}" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_NAME}/attribute.repository/${REPO_SLUG}"

# 5. Extract full WIF Provider resource path (needed for GRAFT_SECOPS_WIF_PROVIDER)
export WIF_PROVIDER="$(gcloud iam workload-identity-pools providers describe "${PROVIDER_NAME}" \
  --project="${PROJECT_ID}" \
  --location="global" \
  --workload-identity-pool="${POOL_NAME}" \
  --format="value(name)")"
```

---

## 3. Pre-Flight Dry-Run Verification

Test the entire integration chain before saving variables. This generates an impersonated OAuth2 token and tests the Chronicle `v1` `:verifyRuleText` endpoint.

Run with `-i -sS` so HTTP headers and error responses are always visible:

```bash
# 1. Impersonate the Service Account to generate a short-lived access token
TEST_TOKEN="$(gcloud auth print-access-token --impersonate-service-account="${SA_EMAIL}")"

# 2. Build the Chronicle v1 API base endpoint
API_BASE="https://${SECOPS_LOCATION}-chronicle.googleapis.com/v1/projects/${PROJECT_ID}/locations/${SECOPS_LOCATION}/instances/${INSTANCE_ID}"

# 3. Submit a syntax dry-run verification
curl -i -sS -X POST \
  -H "Authorization: Bearer ${TEST_TOKEN}" \
  -H "Content-Type: application/json" \
  "${API_BASE}:verifyRuleText" \
  -d '{
    "ruleText": "rule graft_preflight_check {\n  meta:\n    author = \"Graft\"\n  events:\n    $e.metadata.event_type = \"USER_LOGIN\"\n  condition:\n    $e\n}"
  }'
```

**Expected Response:**

```http
HTTP/2 200
content-type: application/json; charset=UTF-8

{
  "success": true
}
```

---

## 4. Local Workstation & GitHub Actions Configuration

Once the dry-run passes, run this snippet directly in Cloud Shell to print the unified configuration block on screen:

```bash
TARGET_ENV_UPPER="${TARGET_ENV_UPPER:-PROD}"
cat <<EOF

==============================================================================
 GRAFT UNIFIED CONFIGURATION (${TARGET_ENV_UPPER})
==============================================================================
export GRAFT_SECOPS_${TARGET_ENV_UPPER}_PROJECT="${PROJECT_ID}"
export GRAFT_SECOPS_${TARGET_ENV_UPPER}_LOCATION="${SECOPS_LOCATION}"
export GRAFT_SECOPS_${TARGET_ENV_UPPER}_INSTANCE_ID="${INSTANCE_ID}"
export GRAFT_SECOPS_${TARGET_ENV_UPPER}_SA_EMAIL="${SA_EMAIL}"
export GRAFT_SECOPS_WIF_PROVIDER="${WIF_PROVIDER}"
==============================================================================
EOF
```

### 1. Local Workstation Configuration (`src/graft/engines/secops/.env`)

Copy [`.env.example`](../.env.example) to `src/graft/engines/secops/.env` (automatically loaded by Graft at startup and ignored by Git via `.gitignore`) and paste the exported block:

```bash
cp src/graft/engines/secops/.env.example src/graft/engines/secops/.env
```

Locally, Graft authenticates directly against GCP via `gcloud` service account impersonation (Option 1) or via `GRAFT_SECOPS_TOKEN` (Option 2).

### 2. GitHub Actions CI/CD Configuration (`gh secret` & `gh variable`)

Register the secrets and repository variables in your GitHub repository (**Settings $\rightarrow$ Secrets and variables $\rightarrow$ Actions** or via the GitHub CLI):

```bash
# 1. Register Workload Identity Provider and Service Account Email as encrypted GitHub Secrets
gh secret set GRAFT_SECOPS_WIF_PROVIDER --body "${WIF_PROVIDER}" --repo "${REPO_SLUG}"
gh secret set "GRAFT_SECOPS_${TARGET_ENV_UPPER}_SA_EMAIL" --body "${SA_EMAIL}" --repo "${REPO_SLUG}"

# 2. Register Project, Location, and Instance ID as GitHub Repository Variables
gh variable set "GRAFT_SECOPS_${TARGET_ENV_UPPER}_PROJECT" --body "${PROJECT_ID}" --repo "${REPO_SLUG}"
gh variable set "GRAFT_SECOPS_${TARGET_ENV_UPPER}_LOCATION" --body "${SECOPS_LOCATION}" --repo "${REPO_SLUG}"
gh variable set "GRAFT_SECOPS_${TARGET_ENV_UPPER}_INSTANCE_ID" --body "${INSTANCE_ID}" --repo "${REPO_SLUG}"
```

> [!IMPORTANT]
> **Action Required: Copy and record these 5 values before closing Cloud Shell.**  
> Once you close the Cloud Shell session, session environment variables are cleared from terminal memory. GitHub Actions uses `GRAFT_SECOPS_WIF_PROVIDER` and `GRAFT_SECOPS_${TARGET_ENV_UPPER}_SA_EMAIL` to authenticate automatically via OIDC, eliminating static service account JSON keys.

---

## 5. Reference: Secret & Variable Matrix

All variables and secrets strictly use the unified `GRAFT_SECOPS_` namespace:

### GitHub Secrets (`${{ secrets.* }}`)

| Secret Name | Target Scope | Provisioned By / Description |
| :--- | :---: | :--- |
| `GRAFT_SECOPS_WIF_PROVIDER` | Global / CI | Full WIF provider resource path (`projects/<NUM>/locations/global/workloadIdentityPools/graft-pool/providers/graft-gh-provider`) |
| `GRAFT_SECOPS_STAGING_SA_EMAIL` | Staging (PR) | Staging Service Account email (`graft-secops-deployer@<STAGING_PROJECT>.iam.gserviceaccount.com`) |
| `GRAFT_SECOPS_PROD_SA_EMAIL` | Production (`main`) | Production Service Account email (`graft-secops-deployer@<PROD_PROJECT>.iam.gserviceaccount.com`) |

### GitHub Variables (`${{ vars.* }}`)

| Variable Name | Target Scope | Value Description |
| :--- | :---: | :--- |
| `GRAFT_SECOPS_STAGING_PROJECT` | Staging (PR) | GCP Project ID hosting the Staging SecOps tenant |
| `GRAFT_SECOPS_STAGING_LOCATION` | Staging (PR) | Multi-region location (`us`, `europe-west3`, etc.) |
| `GRAFT_SECOPS_STAGING_INSTANCE_ID` | Staging (PR) | Staging Customer ID (UUID from SecOps Organization Details) |
| `GRAFT_SECOPS_PROD_PROJECT` | Production (`main`) | GCP Project ID hosting the Production SecOps tenant |
| `GRAFT_SECOPS_PROD_LOCATION` | Production (`main`) | Multi-region location (`us`, `europe-west3`, etc.) |
| `GRAFT_SECOPS_PROD_INSTANCE_ID` | Production (`main`) | Production Customer ID (UUID from SecOps Organization Details) |

### Local Workstation Environment Variables (`.env`)

| Variable Name | Target Scope | Description |
| :--- | :---: | :--- |
| `GRAFT_SECOPS_PROD_PROJECT` | Local / Prod | GCP Project ID hosting the Production SecOps tenant |
| `GRAFT_SECOPS_PROD_LOCATION` | Local / Prod | Multi-region location (`us`, `europe-west3`, etc.) |
| `GRAFT_SECOPS_PROD_INSTANCE_ID` | Local / Prod | Production Customer ID UUID |
| `GRAFT_SECOPS_PROD_SA_EMAIL` | Local / Prod | Production automation service account email (for `gcloud` impersonation) |
| `GRAFT_SECOPS_STAGING_PROJECT` | Local / Staging | GCP Project ID hosting the Staging SecOps tenant (for `verify` & `test`) |
| `GRAFT_SECOPS_STAGING_LOCATION` | Local / Staging | Staging multi-region location (`us`, `europe-west3`, etc.) |
| `GRAFT_SECOPS_STAGING_INSTANCE_ID` | Local / Staging | Staging Customer ID UUID |
| `GRAFT_SECOPS_STAGING_SA_EMAIL` | Local / Staging | Staging automation service account email |
| `GRAFT_SECOPS_PROJECT` | Single-Tenant / Lab | Fallback GCP Project ID when `PROD_*` / `STAGING_*` are omitted |
| `GRAFT_SECOPS_LOCATION` | Single-Tenant / Lab | Fallback multi-region location when `PROD_*` / `STAGING_*` are omitted |
| `GRAFT_SECOPS_INSTANCE_ID` | Single-Tenant / Lab | Fallback Customer ID UUID when `PROD_*` / `STAGING_*` are omitted |
| `GRAFT_SECOPS_SA_EMAIL` | Single-Tenant / Lab | Fallback automation service account email |
| `GRAFT_SECOPS_TOKEN` | Local / Any | Direct GCP OAuth2 Bearer token override (Option 2). Takes precedence over `gcloud` |
| `GRAFT_GCP_TOKEN` / `GRAFT_TOKEN` | Local / Any | Secondary and generic bearer token fallbacks when `GRAFT_SECOPS_TOKEN` is unset |

> [!NOTE]
> **Single-Tenant Mode:** When operating with a single SecOps instance shared between testing and production, you only need to register the 5 Production items (`GRAFT_SECOPS_PROD_*` and `GRAFT_SECOPS_WIF_PROVIDER`). Graft automatically falls back to the production instance coordinates for PR validation and replay tests when staging variables are not defined.

---

## 6. Authentication Architecture: GitHub Actions (CI/CD) vs. Local Workstation

Graft adheres to a strict **stdlib-first architecture** and intentionally avoids importing 3rd-party GCP SDKs or client libraries (such as `google-auth`, `google-cloud-storage`, or `google-api-python-client`) into its production source code. All HTTP requests route through the Python standard library (`urllib.request`).

Because Google SecOps REST endpoints require a valid OAuth2 Bearer token (`Authorization: Bearer <token>`), authentication must be handled directly with Google Cloud Platform depending on your operational environment:

```mermaid
flowchart TD
    subgraph REMOTE["Remote Execution (GitHub Actions CI/CD)"]
        direction TB
        RUNNER["GitHub Actions Runner"] --> OIDC["GitHub OIDC Token<br/>(ACTIONS_ID_TOKEN_REQUEST_URL)"]
        OIDC --> WIF["GCP Workload Identity Federation<br/>(GRAFT_SECOPS_WIF_PROVIDER)"]
        WIF --> STS["GCP Security Token Service"]
        STS --> SA_TOKEN_REMOTE["Short-Lived SA Bearer Token<br/>(graft-secops-deployer)"]
        SA_TOKEN_REMOTE --> CHRONICLE_API_REMOTE["Google SecOps REST API"]
    end

    subgraph LOCAL["Local Developer Workstation (CLI)"]
        direction TB
        DEV["Developer Workstation"] --> AUTH_CHOICE{"Direct GCP Auth Option"}
        
        AUTH_CHOICE -- "Option 1 (Automatic)" --> GCLOUD["gcloud CLI Installed<br/>(gcloud auth login)"]
        GCLOUD --> SA_IMPERSONATE["gcloud auth print-access-token<br/>--impersonate-service-account"]
        SA_IMPERSONATE --> SA_TOKEN_LOCAL["Short-Lived Access Token"]
        SA_TOKEN_LOCAL --> CHRONICLE_API_LOCAL["Google SecOps REST API"]

        AUTH_CHOICE -- "Option 2 (Token Override)" --> TOKEN_ENV["GRAFT_SECOPS_TOKEN / GRAFT_GCP_TOKEN<br/>(in .env or shell export)"]
        TOKEN_ENV --> CHRONICLE_API_LOCAL
    end
```

### 1. Remote CI/CD: Workload Identity Federation (WIF)
In GitHub Actions, each workflow runner receives a cryptographically signed OpenID Connect (OIDC) JWT token issued by GitHub (`https://token.actions.githubusercontent.com`). GCP verifies GitHub's signature, evaluates repository claim conditions (`assertion.repository == 'owner/repo'`), and exchanges it via GCP Security Token Service (STS) for temporary credentials impersonating `graft-secops-deployer`. This eliminates static private keys or long-lived secrets in GitHub.

Because local developer workstations cannot generate GitHub-signed OIDC assertions, WIF is strictly available to GitHub Actions runners.

### 2. Local Workstation: Direct GCP Authentication
Without 3rd-party client libraries, local authentication must be done directly against GCP via one of two options:

#### Option 1: Google Cloud CLI (`gcloud`) Service Account Impersonation (Recommended Best Practice)
When `google-cloud-cli` is installed locally, Graft's `SecOpsAuthResolver` executes:
```bash
gcloud auth print-access-token --impersonate-service-account=<SA_EMAIL>
```
- **How It Works:** When you authenticate once with `gcloud auth login`, GCP issues a long-lived **refresh token** stored securely in your local user profile (`~/.config/gcloud/`).
- **Is It Permanent?** Yes. Unlike access tokens, `gcloud`'s underlying refresh token does not expire after an hour; it remains persistent across terminal sessions (subject only to corporate SSO/Cloud Identity reauth policies, typically 14 to 30 days, or manual revocation). Whenever Graft executes a command, `gcloud` automatically uses the refresh token to call the GCP IAM Credentials API (`generateAccessToken`), minting fresh, short-lived 1-hour access tokens in the background on demand.
- **Why It Is Best Practice:**
  - **Zero Manual Overhead:** You never have to copy-paste tokens or edit `.env` files every hour.
  - **Enhanced Security:** No raw OAuth bearer tokens are saved in plaintext on disk or shell history.
  - **Auditable & Revocable:** Impersonation events are logged in GCP Cloud Audit Logs, and access can be revoked instantly in IAM.
- **Practicality Caveat:** While architecturally best-practice, Option 1 requires `gcloud` installed locally on the developer workstation and requires the user to hold `roles/iam.serviceAccountTokenCreator` on the automation service account. On locked-down corporate workstations, minimal Docker containers, or environments where installing external CLIs is restricted, this can be cumbersome.

#### Option 2: Explicit GCP Bearer Token (`GRAFT_SECOPS_TOKEN` or `GRAFT_GCP_TOKEN`) (Fast Fallback)
If `gcloud` is not installed on your local machine (e.g. minimal environments, remote jumpboxes, or quick ad-hoc operations), you can pass an impersonated token directly via the environment or `src/graft/engines/secops/.env`:
```bash
export GRAFT_SECOPS_TOKEN="<access_token>"
```
- **How to Generate (Default 1-Hour TTL):** Run the impersonation command in Google Cloud Shell or any machine with `gcloud` access:
  ```bash
  gcloud auth print-access-token --impersonate-service-account="${SA_EMAIL}"
  ```
- **Extending Token Lifetime Up to 12 Hours (`43,200s`):** By default, GCP OAuth 2.0 access tokens (`ya29...`) expire after **1 hour (`3,600` seconds)**, after which API requests fail with `401 UNAUTHENTICATED`. If your GCP organization permits extended service account credential lifetimes (`constraints/iam.allowServiceAccountCredentialLifetimeExtension`), pass `--lifetime=43200` to mint a token valid for up to **12 hours** (the hard GCP maximum):
  ```bash
  gcloud auth print-access-token \
    --impersonate-service-account="${SA_EMAIL}" \
    --lifetime=43200
  ```
- **One-Liner to Refresh `GRAFT_SECOPS_TOKEN`:**
  ```bash
  echo "export GRAFT_SECOPS_TOKEN=\"$(gcloud auth print-access-token --impersonate-service-account=${SA_EMAIL})\""
  ```
- **Precedence Note:** When `GRAFT_SECOPS_TOKEN` is non-empty in `.env` or your shell environment, it takes precedence over `gcloud`. If you later install `gcloud` locally and switch to Option 1, comment out or remove `GRAFT_SECOPS_TOKEN` from `.env` so Graft refreshes tokens automatically.
- **When to Use:** Ideal for rapid verification, temporary operator sessions, or lightweight environments where installing the full Google Cloud SDK is impractical.

### 3. Token Resolution Order
When resolving a bearer token in `SecOpsAuthResolver`, Graft evaluates explicit environment token overrides in strict order before invoking `gcloud auth print-access-token`:
- **1. `GRAFT_SECOPS_TOKEN`:** Engine-specific GCP OAuth2 bearer token override (highest precedence).
- **2. `GRAFT_GCP_TOKEN`:** Cloud-scoped GCP OAuth2 bearer token fallback.
- **3. `GRAFT_TOKEN`:** Generic platform bearer token fallback.

---

## 7. Google Curated Rule Sets & Managed Manifest (`rulesets/secops/managed/index.yaml`)

Google SecOps provides Curated Rule Sets—vendor-managed detection packages maintained by Google Cloud Threat Intelligence (GCTI). Graft manages the entire curated content lifecycle declaratively through a single consolidated manifest: [`rulesets/secops/managed/index.yaml`](../../../../../rulesets/secops/managed/index.yaml), and supports optional registration of individual curated rulesets in `rulesets/secops/managed/<rule_name>.yaml` for MITRE ATT&CK coverage and SOC runbooks.

> [!NOTE]
> **Public Curated Catalog Metadata vs. Private Operational State:**
> The vendor-managed detection catalog metadata tracked in `rulesets/secops/managed/index.yaml` (category names, ruleset titles, descriptions, and catalog UUIDs) represents standard vendor content that is publicly published in official Google Cloud documentation (see [Google SecOps Curated Detections](https://docs.cloud.google.com/chronicle/docs/detection/curated-detections) and [Review Curated Detection Categories](https://docs.cloud.google.com/chronicle/docs/detection/cloud-threats-category)). However, live production deployment states (`enabled`, `alerting`) and operational exclusions (`findingsRefinements`) expose monitoring blind spots and internal entity identities (hostnames, IP ranges, usernames, service accounts) and must always be kept in a private repository.

```mermaid
flowchart TD
    MANIFEST["<b>rulesets/secops/managed/index.yaml</b>"]
    CATS["<b>categories:</b><br/>Curated RuleSet Categories & Deployments"]
    EXCLS["<b>exclusions:</b><br/>Detection Exclusions (findingsRefinements)"]
    REG["<b>rulesets/secops/managed/&lt;rule&gt;.yaml</b><br/>Optional 4-Block Registration<br/>Links via <code>managed.id</code>"]

    MANIFEST --> CATS
    MANIFEST --> EXCLS
    REG -- "managed.id" --> RS

    CATS --> RS["<b>Curated RuleSets</b><br/>• PRECISE (enabled, alerting)<br/>• BROAD (enabled, alerting)"]
    EXCLS --> APP["<b>Target Application:</b><br/>• ruleset_id (Curated RuleSet UUID)<br/>• rule_id (Custom Rule Name/ID)"]

    RS --> SEC_DEP["CuratedRuleSetDeployments API<br/><code>PATCH .../curatedRuleSetDeployments/{type}</code>"]
    APP --> SEC_FR["findingsRefinements & Deployments API<br/><code>POST findingsRefinements</code><br/><code>PATCH .../deployment</code>"]
```

### Hierarchy & Deployment Precision

Google SecOps organizes curated detections in a 3-tier hierarchy:
1. **Category:** High-level threat vertical (e.g. *Cloud Threats*, *Linux Threats*, *Windows Threats*). Each category has a UUID.
2. **Curated Rule Set:** A functional grouping of detection rules (e.g. *Malware Signals - Suspicious Execution*). Each ruleset has a UUID.
3. **Deployments:** Every curated ruleset provides two operational deployment models:
   - **`PRECISE`:** Strict, high-confidence detection logic tailored to produce actionable, high-fidelity SOC alerts with minimal false positives. Google strongly recommends enabling `PRECISE` first.
   - **`BROAD`:** Heuristic, exploratory detection logic designed for comprehensive threat hunting and broader behavioral visibility. Often run with `alerting: false` to avoid alert fatigue.

### Managed Manifest Format

The manifest [`rulesets/secops/managed/index.yaml`](../../../../../rulesets/secops/managed/index.yaml) adheres to [`src/graft/engines/secops/schemas/managed.schema.json`](../schemas/managed.schema.json):

```yaml
categories:
  - name: "Linux Threats"
    id: "a5366ed8-3746-2423-a972-98535279f96a"
    rulesets:
      - id: "1c4ab1f6-d801-d6a9-1177-3ec3dd5bcbe9"
        name: "Malware Signals - Suspicious Execution"
        deployments:
          - type: PRECISE
            enabled: true
            alerting: false
          - type: BROAD
            enabled: false
            alerting: false

exclusions:
  - id: "exclude-backup-automation"
    description: "Exclude authorized overnight backup automation from Suspicious Execution"
    rule_id: null
    ruleset_id: "1c4ab1f6-d801-d6a9-1177-3ec3dd5bcbe9"
    expression: 'principal.hostname = "backup-server.corp.internal"'
```

### Optional Registration of Curated Rule Sets (`rulesets/secops/managed/<rule_name>.yaml`)

To include an enabled Curated Rule Set in MITRE ATT&CK Navigator heatmaps (`graft export navigator`) and governance catalogs (`graft export catalog`), copy its `id` UUID from `rulesets/secops/managed/index.yaml` and scaffold a 4-block registered managed rule envelope:

```bash
graft secops new gcti_breach_network_indicator_matched --managed 433faf9e-4d51-f284-c35b-009528ecff05
```

`graft lint` verifies that `managed.id` exists in `rulesets/secops/managed/index.yaml` and that no two registered YAML files reference the same ruleset UUID. Live deployment status (`enabled | silent | disabled`) is resolved automatically from the ruleset's `PRECISE`/`BROAD` deployments in `index.yaml`.

---

## 8. Detection Exclusions (`findingsRefinements`) & Operator Runbook

In Google SecOps, detection exceptions are officially termed **Findings Refinements** (`findingsRefinements`). Exclusions allow operators to suppress known benign activity from generating alerts without modifying underlying curated detection logic.

### API Architecture & Protocol Mechanics

Unlike custom rules, exclusions in Google SecOps follow a decoupled, two-stage resource model:

```mermaid
sequenceDiagram
    participant Reconciler as Graft GitOps Reconciler
    participant RefinementAPI as SecOps findingsRefinements API
    participant DeploymentAPI as SecOps Refinement Deployment API

    Note over Reconciler,DeploymentAPI: Step 1: Create Refinement Logic
    Reconciler->>RefinementAPI: POST /findingsRefinements<br/>{"displayName": "...", "query": "...", "type": "DETECTION_EXCLUSION"}
    RefinementAPI-->>Reconciler: 200 OK {"name": ".../findingsRefinements/fr_01234567-89ab-..."}

    Note over Reconciler,DeploymentAPI: Step 2: Configure & Activate Deployment
    Reconciler->>DeploymentAPI: PATCH /findingsRefinements/{id}/deployment<br/>{"enabled": true, "archived": false, "detectionExclusionApplication": {"curatedRuleSets": [...]}}
    DeploymentAPI-->>Reconciler: 200 OK

    Note over Reconciler,DeploymentAPI: Retirement / Deletion Workflow
    Reconciler->>DeploymentAPI: PATCH /findingsRefinements/{id}/deployment<br/>{"enabled": false, "archived": true}
    DeploymentAPI-->>Reconciler: 200 OK (Exclusion Retired)
```

1. **Refinement Definition (`findingsRefinements`):**
   - Holds the human-readable `displayName`, the UDM filter `query`, and the type `DETECTION_EXCLUSION`.
   - The SecOps API generates an immutable UUID resource name: `projects/{project}/locations/{location}/instances/{instance}/findingsRefinements/{fr_uuid}`.
2. **Refinement Deployment (`findingsRefinements/{id}/deployment`):**
   - Governs execution state: `enabled` (boolean) and `archived` (boolean).
   - Associates the exclusion with target detectors via `detectionExclusionApplication`:
     - `curatedRuleSets`: List of full resource paths to curated rulesets.
     - `rules`: List of full resource paths to custom detection rules.
3. **Retirement Semantics (No Hard DELETE):**
   - The Google SecOps API does not support HTTP `DELETE /findingsRefinements/{id}`.
   - To safely retire an exclusion, Graft patches the deployment sub-resource with `{"enabled": false, "archived": true}`. Archived exclusions are ignored during synchronization, preventing stale exclusions from remaining active.
4. **Idempotent Reconciliation:**
   - In `managed/index.yaml`, operators assign a human-readable `id` slug (e.g. `exclude-ansible-runner`).
   - When synchronizing, Graft matches exclusions by `id` first, and falls back to `description` (`displayName`). This ensures seamless reconciliation even after SecOps assigns an internal `fr_{uuid}`.

### Exclusion Expression Grammar (UDM Syntax)

Exclusion queries evaluate against Unified Data Model (UDM) fields. Unlike YARA-L rule bodies, exclusion queries **do not use event variable prefixes** (never prefix with `$e.` or `$u.`):

| Target Filter | Valid Expression Syntax |
| :--- | :--- |
| **Hostname** | `principal.hostname = "authorized-host.corp.internal"` |
| **User ID** | `principal.user.userid = "svc-backup-runner"` |
| **IP Address** | `principal.ip = "10.128.0.50"` |
| **File Path Prefix (Regex)** | `target.file.full_path = /opt\/corp\/tools\/.*/` |
| **Command Line Substring** | `principal.process.command_line = /.*--safe-mode.*/` |
| **Compound AND Condition** | `principal.user.userid = "svc-deployer" and target.process.file.name = "terraform"` |

### Operator Runbook: Creating, Deploying, and Retiring an Exclusion

Follow this step-by-step operational runbook:

#### Step 1: Identify the Target RuleSet
1. Open [`rulesets/secops/managed/index.yaml`](../../../../../rulesets/secops/managed/index.yaml).
2. Locate the ruleset where false positives occur (e.g. search for `"Malware Signals - Suspicious Execution"`).
3. Copy its `id` UUID (e.g. `1c4ab1f6-d801-d6a9-1177-3ec3dd5bcbe9`).

#### Step 2: Formulate and Test the UDM Expression
Formulate a precise UDM filter matching the benign activity without broadening scope:
```text
principal.user.userid = "svc-maintenance-runner"
```

#### Step 3: Add to `rulesets/secops/managed/index.yaml`
Add the exclusion entry to the `exclusions:` list at the bottom of the file:

```yaml
exclusions:
  - id: "exclude-maintenance-runner-suspicious-exec"
    description: "Exclude maintenance runner from Suspicious Execution"
    rule_id: null
    ruleset_id: "1c4ab1f6-d801-d6a9-1177-3ec3dd5bcbe9"
    expression: 'principal.user.userid = "svc-maintenance-runner"'
```

#### Step 4: Validate Locally
Run Graft's validation suite:

```bash
# Validate manifest schema conformity
uv run graft lint

# Inspect pending additions against the live SecOps tenant
uv run graft secops diff --target=managed
```

Expected output:
```text
=== Google SecOps Managed Content Diff ===
[+] Exclusion to create: exclude-maintenance-runner-suspicious-exec
```

#### Step 5: Merge via PR & Deploy
Open a Pull Request. Once reviewed and merged into `main`:
- The GitHub Actions deploy workflow executes `graft secops apply --env production --all`.
- Graft creates the refinement in SecOps, sets its target curated ruleset, and activates it.
- Within minutes, incoming events matching the expression will be excluded from alert generation.

#### Step 6: Retiring an Exclusion (Rollback / Decommission)
When an exclusion is no longer needed:
1. Delete its entry from the `exclusions:` block in `rulesets/secops/managed/index.yaml` (or leave `exclusions: []`).
2. Run `uv run graft lint` and commit:
   ```bash
   git commit -am "secops: rollback test exclusion for suspicious execution curated ruleset"
   ```
3. Push to `main`. During deployment, Graft detects the removed exclusion and automatically disables and archives its deployment in Google SecOps (`enabled: false, archived: true`).

---

## 9. Custom Rule Reconciliation & Revision Tracking Architecture

In Google SecOps, detection rules are versioned resources. Recreating a rule by deleting and re-creating it (`POST rules`) generates a new server-assigned rule ID, resets detection history, breaks SOAR playbooks tied to the original rule identifier, and creates gaps in monitoring coverage.

Graft implements an in-place **Custom Rule Reconciliation Engine** ([`CustomRuleReconciler`](../../../core/reconciler.py) via `RuleDeployerPort`, distinct from [`GitOpsReconciler`](../../../core/reconciler.py) which reconciles vendor-managed content and exclusions via `ManagedEnginePort`) and adapter ([`SecOpsDeployerAdapter`](../deployer.py)) that updates rule text and deployment states in-place, preserving rule continuity, audit history, and detection timelines.

```mermaid
sequenceDiagram
    autonumber
    participant Core as CustomRuleReconciler
    participant Adapter as SecOpsDeployerAdapter
    participant API as Chronicle RuleService

    Note over Core,API: 1. Fetch Remote State
    Core->>Adapter: list_rules()
    Adapter->>API: GET rules?view=FULL
    API-->>Adapter: List of active rules & text
    Adapter->>API: GET rules/-/deployments
    API-->>Adapter: Deployment states (enabled, alerting)
    Adapter-->>Core: Tuple of remote RuleEnvelopes

    Note over Core,API: 2. In-Memory Diffing
    Core->>Core: secops_rule_content_matches(desired, remote)
    Core->>Core: Compare deployment.enabled & alerting

    alt Unchanged Rule (No Drift)
        Core->>Core: Skip rule (0 API calls)
    else Content or Deployment Drift Detected
        Note over Core,API: 3. In-Place Update & Revision
        Core->>Adapter: update_rule(rule)
        Adapter->>API: PATCH rules/{rule_id}?update_mask=text
        API-->>Adapter: New Rule revision created (ru_...)
        Adapter->>API: PATCH rules/{rule_id}/deployment?update_mask=enabled,alerting
        API-->>Adapter: Deployment state synchronized
    end
```

### Reconciliation Algorithm

The custom rule reconciliation pipeline executes five discrete stages:

#### 1. Inventory & Deployment Aggregation
- **Rule Retrieval:** Fetches full rule text and metadata for all tenant rules via `GET /v1/projects/{project}/locations/{location}/instances/{instance}/rules?view=FULL`.
- **Deployment Binding:** Aggregates live deployment states via `GET /v1/projects/.../rules/-/deployments` to establish the exact `(enabled: bool, alerting: bool)` status for every rule without issuing N sequential requests.

#### 2. Three-Tier Content Normalization & Matching
To prevent spurious diffs caused by whitespace differences, platform line endings, or synthesized metadata headers, [`secops_rule_content_matches`](../adapter.py) evaluates equivalence across three tiers:

- **Tier 1 (Raw Logic Equivalence):** Compares the normalized rule logic text directly (`\r\n` converted to `\n` and stripped).
- **Tier 2 (Synthesized YARA-L Equivalence):** Compares the remote rule against the locally synthesized YARA-L rule (incorporating standard metadata fields: `meta: id = ...`, `description = ...`).
- **Tier 3 (Semantic Deconstruction Equivalence):** Deconstructs the remote YARA-L rule into domain components to compare normalized logic and verify that metadata fields (`meta.id`, `description`) strictly match the desired Git envelope, eliminating whitespace/formatting drift while ensuring Graft UUIDs are faithfully preserved in SecOps.

#### 3. Deployment State Verification
In addition to YARA-L logic, Graft verifies deployment coordinates:
- `desired.deployment.enabled == remote.deployment.enabled`
- `desired.deployment.alerting == remote.deployment.alerting`

If either content *or* deployment state differs, the rule is scheduled for update in `rules_to_update`.

#### 4. Atomic In-Place Revision Update
When an update is required:
1. **Rule Text Update:** Issues `PATCH /v1/projects/.../rules/{rule_id}?update_mask=text` containing the synthesized YARA-L rule. Google SecOps compiles the new logic, creates a new revision identifier (`ru_<uuid>`), and preserves the primary rule identifier.
2. **Deployment State Update:** Issues `PATCH /v1/projects/.../rules/{rule_id}/deployment?update_mask=enabled,alerting` to enforce desired alert routing.

#### 5. Zero-Cost No-Op Guarantee
If the remote rule's logic and deployment state already match the Git definition:
- No `PATCH` requests are sent.
- Zero revisions are created in Google SecOps.
- The step completes in-memory in sub-second time.

---

### Out-of-Band Drift Detection & Self-Healing

When an operator, security analyst, or external integration modifies a detection directly in the Google SecOps console:

1. **Drift Detection:** Running `graft secops diff --all` (or scheduled drift monitoring) scans the full catalog, detects the discrepancy, and exits with code `2`:
   ```text
   === Custom Rules Diff ===
   [~] Custom rule to update: workspace_nrd_email_opened (ID: ru_12345678-abcd-ef01-2345-6789abcdef01)
   ```
   *(Note: Running `graft secops diff` without `--all` operates in Scoped Mode, scoping reconciliation only to locally modified detection files).*

2. **Authoritative Healing:** Running `graft secops apply --all` overwrites the out-of-band edit, reconciling the tenant back to the exact version declared in Git:
   ```text
   Applied custom rules: 0 created, 1 updated.
   ```

---

## 10. Brownfield Engine Onboarding & Reverse Sync (`graft secops pull`)

When deploying Graft into an existing Google SecOps tenant, the SIEM already contains live custom YARA-L rules and active Google Curated Rule Sets.

To bootstrap Graft without manual transcription:

1. **Execute Unified Reverse Sync:**
   ```bash
   uv run graft secops pull --env production
   ```
   This performs a two-track ingestion:
   - **Custom Rules:** Fetches all tenant rules via `GET rules?view=FULL`, decompiles YARA-L headers and metadata, generates standard 5-block envelope YAMLs, and populates `rulesets/secops/custom/*.yaml`.
   - **Managed Manifest:** Ingests live curated rulesets and exclusions into `rulesets/secops/managed/index.yaml`.

2. **Verify & Enrich:**
   ```bash
   uv run graft lint
   ```
   Review imported rules, enrich operational runbooks, and add MITRE ATT&CK technique tags.

3. **Commit & Cutover:**
   ```bash
   git add rulesets/
   git commit -m "secops: import detection baseline from production tenant"
   git push origin main
   ```
   Merging to `main` completes the cutover, declaring Git as the permanent, authoritative Source of Truth.

For full architectural details, see the **[Engine Adoption & Lifecycle Guide](../../../../../docs/operators/adoption.md)**.

---

## 11. Google SecOps Data Tables & Dataset Synchronization (`datasets/<name>.yaml`)

Google SecOps deprecated legacy Reference Lists in favor of **Data Tables** (`dataTables`). Graft integrates engine-agnostic string datasets (`datasets/<name>.yaml`) directly with the Chronicle `v1` Data Tables REST API via [`SecOpsDatasetAdapter`](../datasets.py).

```mermaid
sequenceDiagram
    autonumber
    participant Core as DatasetReconciler
    participant Adapter as SecOpsDatasetAdapter
    participant API as Chronicle DataTableService (v1)

    Note over Core,API: 1. Fetch Target Tables by Name (or Discover All on Pull)
    Core->>Adapter: list_datasets(names=...)
    Adapter->>API: GET dataTables/{name}
    API-->>Adapter: Table metadata (1 STRING column: "value")
    Adapter->>API: GET dataTables/{name}/dataTableRows (paginated)
    API-->>Adapter: Row values
    Adapter-->>Core: Tuple of DatasetEnvelopes

    alt New Dataset (Create)
        Core->>Adapter: create_dataset(dataset)
        Adapter->>API: POST dataTables?dataTableId={name}
        opt dataset.values is non-empty
            Adapter->>API: POST dataTables/{name}/dataTableRows:bulkReplace
        end
    else Modified or Deprecated Dataset (Update)
        Core->>Adapter: update_dataset(dataset)
        Adapter->>API: PATCH dataTables/{name}?updateMask=description
        alt dataset.values is non-empty
            Adapter->>API: POST dataTables/{name}/dataTableRows:bulkReplace
        else dataset.values is empty (all TTLs expired or archived)
            Adapter->>API: GET dataTables/{name}/dataTableRows
            Adapter->>API: DELETE dataTables/{name}/dataTableRows/{row_id}
        end
    end
```

### 1. Canonical Single-Column `value` Mapping & Empty Table Handling
- Every Graft dataset in `datasets/<name>.yaml` is provisioned in Google SecOps with:
  - `dataTableId`: `metadata.name` (`^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$`).
  - `description`: `metadata.description` (or `"Deprecated on Graft"` when archived under `datasets/_archived/`).
  - `columnInfo`: `[{"columnIndex": 0, "originalColumn": "value", "columnType": "STRING"}]`.
- In YARA-L 2.0 rules, analysts reference the dataset using `%<name>.value` (e.g., `not $net.principal.ip in %known_scanner_ips.value`).
- **Atomic 1,000-Row Ceiling (`0..1,000` Values):** Chronicle's `dataTableRows:bulkReplace` endpoint accepts a maximum of `1,000` rows per atomic request. Graft enforces `maxItems: 1000` in [`base_dataset.schema.json`](../../../core/schemas/base_dataset.schema.json) so every non-empty dataset update executes as a single atomic replacement.
- **Empty & Deprecated Datasets (`0` Rows):** Because Chronicle's `dataTableRows:bulkReplace` rejects empty `requests: []` payloads with `400 INVALID_ARGUMENT`, `SecOpsDatasetAdapter` skips `bulkReplace` when creating an empty table and clears existing rows via `GET dataTables/{name}/dataTableRows` + `DELETE dataTables/{name}/dataTableRows/{row_id}` when updating a dataset whose `ttl:YYYY-MM-DD` values have all expired or that has been moved to `datasets/_archived/`.

### 2. Additive Coexistence & Safe Archival
- During `diff` and `apply`, `SecOpsDatasetAdapter.list_datasets(names=...)` queries only the dataset names tracked in `datasets/` and `datasets/_archived/`. Unmanaged SIEM Data Tables (such as multi-column CMDB exports or CIDR tables) are never queried, flagged as `[?] Untracked`, or deleted.
- If an active dataset in `datasets/<name>.yaml` is deleted in the SecOps console (`404`), `diff` / `apply` recreates it automatically.
- If a dataset is moved to `datasets/_archived/<name>.yaml` and still exists in SecOps, `diff` / `apply` clears its rows to `0` and updates its description to `"Deprecated on Graft"` so rules referencing `%<name>.value` do not break before an operator removes the rule reference and deletes the table in SecOps.

### 3. Pre-Merge `verify` & Staging `test` Handling
- **Pre-Merge Syntax Dry-Run (`graft secops verify`):** When a pull request adds both a new `datasets/<name>.yaml` and a rule referencing `%<name>.value`, the Data Table does not yet exist on the remote tenant. If `:verifyRuleText` returns a compilation diagnostic indicating `metadata unavailable for data table <name>` for a dataset that exists locally in `datasets/<name>.yaml`, [`SecOpsCompilerAdapter.verify_rule`](../compiler.py) automatically substitutes `"graft_verify_placeholder"` for `%<name>.value` in memory and re-verifies the YARA-L syntax.
- **Staging Replay Testing (`graft secops test`):** Before executing `:run` for a rule in Staging, [`SecOpsReplayAdapter`](../replay.py) inspects `rule.logic` for `%<name>.value` references and pre-synchronizes any matching local `datasets/<name>.yaml` files to the Staging tenant so positive and negative exclusion tests evaluate against the active dataset values in Git.

---

## 12. Configuring `deployment`, Authoring Native YARA-L 2.0 `logic`, & CLI Reference

### 1. Configuring `deployment` (`schemas/custom.schema.json`)

Every custom rule in `rulesets/secops/custom/*.yaml` validates its `deployment` block against [`src/graft/engines/secops/schemas/custom.schema.json`](../schemas/custom.schema.json):

```yaml
deployment:
  enabled: true
  alerting: false
  run_frequency: "live"
```

| Field | Type & Constraints | Description |
| :--- | :--- | :--- |
| `enabled` | `boolean` (default `false`) | Whether the custom YARA-L 2.0 rule is actively evaluating UDM telemetry in Google SecOps. |
| `alerting` | `boolean` (default `false`) | Whether rule detections generate live alerts in the SOC triage queue (`enabled: true, alerting: false` runs in silent dark-launch mode). |
| `run_frequency` | `"live" \| "hourly" \| "daily"` (default `"live"`) | Execution cadence for the rule deployment in Google SecOps. |

### 2. Authoring Native YARA-L 2.0 `logic` & Synthesis (`graft secops render`)

In `logic:`, analysts write only the inner YARA-L 2.0 sections (`events:`, optional `match:`, `outcome:`, and `condition:`) without the outer `rule <name> { meta: ... }` wrapper. Running `uv run graft secops render` synthesizes the complete YARA-L 2.0 rule with injected `meta:` attribution (`id`, `description`, `owners`, `mitre_tactic`, `mitre_technique`, `tags`).

### 3. CLI Operations Reference

```bash
# 1. Scaffold a new SecOps custom rule (or --managed <uuid> for a registered Curated Rule Set)
uv run graft secops new workspace_nrd_email_opened

# 2. Validate YAML schemas, %<dataset>.value references, and MITRE mappings offline
uv run graft --json lint

# 3. Render synthesized YARA-L 2.0 rules offline (with injected meta: attribution)
uv run graft --json secops render --all

# 4. Verify YARA-L 2.0 syntax against Chronicle :verifyRuleText
uv run graft --json secops verify --all

# 5. Execute quarantined synthetic UDM replay test vectors in Staging
uv run graft --json secops test

# 6. Diff and apply datasets (Data Tables), custom rules, and managed curated content
uv run graft --json secops diff --all
uv run graft --json secops apply --all

# 7. Pull existing custom rules, Data Tables, and Curated Rule Sets from SecOps into Git
uv run graft --json secops pull
```

---

## 13. Google Cloud Audit Logging & Security Telemetry

Every WIF token exchange and Chronicle API mutation generates an immutable Cloud Audit Log entry in Google Cloud Logging. Monitor these log streams to audit rule deployments and detect anomalous credential usage:

```text
# Query WIF token exchanges and SA impersonation in Google Cloud Logging:
protoPayload.serviceName="iamcredentials.googleapis.com"
protoPayload.methodName="GenerateAccessToken"
protoPayload.authenticationInfo.principalEmail=~"graft-secops-deployer"
```

```text
# Query Chronicle rule, data table, and managed content modifications in Google Cloud Logging:
protoPayload.serviceName="chronicle.googleapis.com"
protoPayload.methodName=~"CreateRule|UpdateRule|DeleteRule|ApplyManaged|CreateDataTable|BulkReplaceDataTableRows"
```
