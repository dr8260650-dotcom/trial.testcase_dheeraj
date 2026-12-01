# CampusFind – Campus Lost and Found Management System

Full-stack web application integrating a **React + TypeScript + Tailwind CSS** frontend, a **Python Django REST Framework** backend, and a **PostgreSQL** relational database.

---

## Project Structure

```text
.
├── .env.example                 # Frontend & proxy environment variables
├── index.html                   # SPA HTML entry point
├── package.json                 # React + Vite + Node server dependencies
├── vite.config.ts               # Vite bundler + /api and /media dev proxy
├── server.ts                    # Port 3000 entrypoint (proxies to DJANGO_API_URL or serves compatible preview API)
├── server/
│   └── store.ts                 # Node preview persistence store (used only when DJANGO_API_URL is unset)
├── src/
│   ├── App.tsx                  # Route guards, role dashboards, API hydration
│   ├── context/AuthContext.tsx  # Memory-only JWT access + refresh state
│   ├── services/api.ts          # Typed DRF REST client, token refresh retry, FormData uploads
│   ├── types/campus.ts          # TypeScript domain models & DRF response types
│   ├── components/              # Layout shell, protected media loader, badges, dialogs
│   ├── pages/                   # Landing, Auth, Discovery, Item Details, Dashboards, Claims, Notifications, Settings
│   └── utils/campusLogic.ts     # Shared validation & matching helpers + unit tests
└── backend/
    ├── manage.py
    ├── requirements.txt
    ├── .env.example             # Django + PostgreSQL + CORS environment variables
    ├── campusfind_backend/      # Django settings, URLs, WSGI/ASGI
    ├── accounts/                # Custom User, JWT auth, registration, profile, password reset
    ├── items/                   # Categories, Locations, Lost/Found reports, search, matching, activity
    ├── claims/                  # Ownership claims, protected evidence media, audit logs, recoveries
    ├── notifications/           # Personal notifications, campus broadcasts, read tracking
    ├── analytics/               # Admin dashboard KPIs, monthly stats, category & location analytics
    ├── core/                    # RBAC permissions, Pillow MIME/size validation, pagination
    ├── database/                # Standalone PostgreSQL DDL, indexes, seed SQL, and reference queries
    └── tests/test_api.py        # Django REST integration test suite
```

---

## 1. Environment Configuration

### Frontend & Proxy (`.env` in project root)

```bash
cp .env.example .env
```

```env
VITE_API_BASE_URL=/api
DJANGO_API_URL=http://127.0.0.1:8000
```

### Django & PostgreSQL (`backend/.env`)

```bash
cp backend/.env.example backend/.env
```

Set `DJANGO_SECRET_KEY` and configure PostgreSQL in `backend/.env`:

```env
DJANGO_SECRET_KEY=replace-with-a-long-random-secret-key
DJANGO_DEBUG=True
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1
DATABASE_URL=postgres://campusfind_app:your_password@localhost:5432/campusfind_db
CORS_ALLOWED_ORIGINS=http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173
CSRF_TRUSTED_ORIGINS=http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173
```

---

## 2. PostgreSQL Database & Django Migrations

Create the PostgreSQL role and database:

```bash
psql -U postgres -c "CREATE USER campusfind_app WITH PASSWORD 'your_password';"
psql -U postgres -c "CREATE DATABASE campusfind_db OWNER campusfind_app;"
```

*(Optional)* Apply the standalone normalized PostgreSQL schema/indexes or inspect reference queries in `backend/database/`:

```bash
psql -U campusfind_app -d campusfind_db -f backend/database/01_schema.sql
psql -U campusfind_app -d campusfind_db -f backend/database/02_indexes.sql
```

Run Django ORM migrations and seed initial categories, campus locations, and sample accounts:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python manage.py migrate
python manage.py seed_campusfind
```

---

## 3. Running Locally (Full Stack)

### Terminal 1 — Start Django REST API (Port `8000`)

```bash
cd backend
source .venv/bin/activate
python manage.py runserver 8000
```

OpenAPI docs are available at `http://localhost:8000/api/docs/`.

### Terminal 2 — Start React Frontend & Proxy (Port `3000`)

```bash
npm install
DJANGO_API_URL=http://127.0.0.1:8000 npm run dev
```

Visit `http://localhost:3000`. Express + Vite automatically forward all `/api/*` and `/media/*` traffic (including `multipart/form-data` uploads and Bearer JWT headers) to Django on port `8000`.

> **Preview Mode:** If `DJANGO_API_URL` is left unset, `npm run dev` serves the matching DRF-compatible REST API directly on port `3000` with file-backed persistence under `data/` and image uploads under `uploads/`.

---

## 4. Production Build

```bash
npm run build
DJANGO_API_URL=http://127.0.0.1:8000 NODE_ENV=production npm start
```

---

## 5. Testing & Verification

### Backend (Django Integration Tests)

```bash
cd backend
source .venv/bin/activate
python manage.py test
```

### Frontend (TypeScript Check, Vite Build, Domain Unit Tests)

```bash
npm run lint
npm run build
npx tsx --test src/utils/campusLogic.test.ts
```
