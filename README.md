# Northstar Supply Co. — Local Web Application Security Lab

A realistic, synthetic e-commerce web application built for **authorized, local educational testing** comparing **Mode A (Vulnerable / Unparameterized)** and **Mode B (Secure / Parameterized)** implementations.

Follows the chapter sequence in [`harshdhamaniya/web-application-security`](https://github.com/harshdhamaniya/web-application-security). See [ROADMAP.md](ROADMAP.md) for the complete chapter mapping.

> **Important:** Run this application **only** on a local machine or an isolated private lab network. Never expose it to the public internet. All accounts, orders, products, and notes are 100% synthetic.

---

## Current Status

- **Phase 1 (Complete):** Core storefront (**Northstar Supply Co.**), registration, login, dashboard, profile, catalog, search, shopping cart, checkout simulation, order lookup, contact form, reviews/feedback, resource downloads/uploads, admin dashboard, REST API, Docker setup, and one-click database reset.
- **Phase 2 (Complete — `07-injection/02-sql-injection.md`):** Dual-mode SQL handling (Mode A unparameterized string formatting with error output vs Mode B parameterized queries and salted password hashing) on:
  - `POST /login` & `POST /api/auth/login`
  - `GET /search?q=...` & `GET /api/products/search?q=...`
  - `GET /products?category=...` & `GET /api/products?category=...`
  - `GET /orders/lookup?ref=...` & `GET /api/orders/lookup?ref=...`

---

## Quick Start (Local Python)

```powershell
python -m pip install -r requirements.txt
python run.py
```

By default, the app listens on `http://127.0.0.1:8080`.

Configure via environment variables (see `.env.example`):

- `LAB_HOST` (default `127.0.0.1`)
- `LAB_PORT` (default `8080`)
- `LAB_MODE` (`vulnerable` or `secure`, default `vulnerable`)
- `LAB_DB_PATH` (default `data/store.db`)

---

## Quick Start (Docker — Isolated Network)

```bash
cp .env.example .env
docker compose up --build -d
```

The Compose file places the container on a dedicated bridge network (`northstar_isolated_lab`, subnet `172.28.0.0/24`), drops all Linux capabilities, enforces `no-new-privileges`, runs as non-root `labuser`, and binds port `8080` to `127.0.0.1` by default.

### Connecting from a Kali Linux Lab VM

1. Put the host and Kali VM on a **host-only / isolated virtual network** (never bridged to a public or corporate network).
2. In `.env`, set `LAB_BIND_IP` to the host's private host-only adapter IP (or set `LAB_HOST=<private-ip>` if running Python directly).
3. Start the container or server and browse from Kali to `http://<private-ip>:8080`.
4. Confirm connectivity via `GET http://<private-ip>:8080/api/health`.

---

## Synthetic Test Accounts

| Role | Username | Email | Password |
| --- | --- | --- | --- |
| Admin | `admin` | `admin@northstar.local` | `NorthstarAdmin!2026` |
| Customer | `alex` | `alex@northstar.local` | `customer123` |
| Customer | `jordan` | `jordan@northstar.local` | `workspace2026` |

---

## Mode A vs Mode B

Switch modes at any time using:
- The **Switch to Mode B / Mode A** button in the top utility bar,
- `POST /api/lab/mode` with JSON `{"mode": "secure"}` or `{"mode": "vulnerable"}`, or
- Per-request HTTP header `X-Lab-Mode: secure` or `X-Lab-Mode: vulnerable`.

---

## Key Endpoints

### Web Pages
- `/` — Storefront home
- `/products` — Product catalog (optional `?category=...`)
- `/products/<id>` — Product details & reviews
- `/search?q=...` — Product search
- `/register`, `/login`, `/logout` — Account authentication
- `/dashboard`, `/profile` — Customer dashboard & profile
- `/cart`, `/checkout` — Shopping cart & simulated checkout
- `/orders/lookup?ref=...` — Order status lookup
- `/files` — Spec sheet downloads & uploads
- `/feedback` — Customer reviews & feedback
- `/contact` — Support contact form
- `/admin` — Admin dashboard (requires admin account)

### REST API
- `GET /api/health`
- `GET /api/categories`
- `GET /api/products` (optional `?category=...`)
- `GET /api/products/<id>`
- `GET /api/products/search?q=...`
- `GET /api/orders/lookup?ref=...`
- `POST /api/auth/login`
- `POST /api/auth/register`
- `GET /api/auth/me`
- `GET /api/lab/mode`, `POST /api/lab/mode`
- `GET /api/lab/chapter`, `POST /api/lab/chapter`
- `GET /api/lab/registry`, `GET /api/lab/registry/<chapter_id>`
- `POST /api/lab/reset`

---

## Resetting the Lab

- **UI:** Click **Reset Data** in the top utility bar.
- **API:** `POST /api/lab/reset`
- **CLI:** `python scripts/reset_db.py`

---

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
