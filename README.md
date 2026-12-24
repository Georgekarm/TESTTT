# Sanad Platform (سَنَد) — Cyber-First IT Operations & SOC Control Plane

Sanad is a **.NET 10 Modular Monolith + React/Next.js** IT operations and security control plane designed with zero Domain Admin credentials, 3-Lock Cryptographic Approvals (Four-Eyes), tamper-evident SHA-256 audit chains, and an outbound-only **C# `.NET 10` SiteSensor** agent (`Sanad.SiteSensor`).

---

## Architecture

- **`src/Hosts/Sanad.Api`** — .NET 10 ASP.NET Core Control Plane API (13 isolated domain modules, Argon2id + HMAC-SHA256 JWT, RFC 6238 TOTP, WebAuthn Passkeys, 3-Lock Distinct 2-Person Approvals, Signed Sensor Job Queue, Live Telemetry, SOC Triage & Playbooks, MCP JSON-RPC 2.0, SSRF-safe Webhooks).
- **`src/Agent/Sanad.SiteSensor`** — Outbound-only `.NET 10` Windows Service / CLI Agent (`ReadOnlyAssessor` by default; `DelegatedOperator` only when explicitly enabled). Collects real local host/network telemetry and executes allowlisted, signed jobs with anti-replay nonce & expiry verification.
- **`src/Modules/*`** — 13 strictly isolated modular monolith domains verified by `Sanad.ArchitectureTests`.
- **`src/Web/sanad-web`** — React / Next.js RTL Arabic & English dashboard UI (memory-only tokens, zero `localStorage` secrets).
- **`infra/postgres/migrations/001..011`** — PostgreSQL schemas with mandatory `ENABLE` + `FORCE ROW LEVEL SECURITY` tenant isolation policies.

---

## Quick Start

### 1. Run Local Preview & Frontend (Port 3000)
```bash
npm install
npm run dev
```
Open `http://localhost:3000`, create your first-run administrator account, and enroll a SiteSensor from **السنسورز والاتصال (Sensors)**.

### 2. Run the .NET 10 Backend (`Sanad.Api`) & Tests
```bash
# Build & run all .NET 10 architecture, rule, and security tests
dotnet test SanadPlatform.sln

# Run the .NET 10 API host
dotnet run --project src/Hosts/Sanad.Api/Sanad.Api.csproj
```

### 3. Start PostgreSQL, Redis & MinIO (Optional Full Production Stack)
```bash
docker compose -f docker-compose.dev.yml up -d
```

### 4. Connect a Real C# `Sanad.SiteSensor` Agent (Windows / Linux / macOS)
1. In the Sanad Dashboard, open **السنسورز (Sensors)** -> **تسجيل SiteSensor جديد**.
2. Copy the one-time token (stored as SHA-256 hash only on the server) or download the generated `install-sanad-sensor.ps1` script.
3. Run the agent in **ReadOnlyAssessor** mode (default safe read-only telemetry) or **DelegatedOperator** mode (executes signed 3-Lock jobs):
```bash
dotnet run --project src/Agent/Sanad.SiteSensor/Sanad.SiteSensor.csproj -- \
  --api-url http://localhost:3000 \
  --token "YOUR_ONE_TIME_SENSOR_TOKEN" \
  --mode ReadOnlyAssessor
```
Pass `--once` to execute a single live telemetry push + job check cycle immediately.

---

## Environment Variables
See `.env.example`. Never commit real secrets, JWT keys, or Ed25519 private keys to source control.
- `SANAD_JWT_SECRET` — 32+ byte HMAC-SHA256 signing key (defaults to ephemeral CSPRNG in dev).
- `SANAD_ED25519_PRIVATE_KEY` — Persistent Ed25519 private key (PEM or Base64) for signing 3-Lock Envelopes and SiteSensor jobs.
- `SANAD_CUSTOM_MODEL_ENDPOINT` — Optional endpoint for your self-hosted fine-tuned open-source GPO PowerShell model.