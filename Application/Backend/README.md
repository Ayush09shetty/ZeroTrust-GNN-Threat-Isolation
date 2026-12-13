# Backend Run Guide

This folder contains two backend services:

- Django for auth, dashboard, network, and database-backed APIs.
- FastAPI for the Top5 GraphSAGE model inference service.

## What You Need

Before starting anything, make sure these are available:

- One shared Python environment at the repo root: `d:\GNN Project\GNN Project\.venv`
- Do not activate `Application/Backend/.venv` or `Application/Agent/venv`; both services use the same repo-root environment.
- PostgreSQL running locally on `localhost:5432`
- Neo4j running locally on `127.0.0.1:7687`
- Model artifacts in `Model/Top5Model/`

## Environment Variables

The backend reads settings from [Application/Backend/.env](.env).

Database settings:

- `DB_NAME`
- `DB_USER`
- `DB_PASSWORD`
- `DB_HOST`
- `DB_PORT`

Neo4j settings:

- `NEO4J_URI`
- `NEO4J_USER`
- `NEO4J_PASSWORD`

## Project Layout

- `backend_project/` contains Django settings and URL routing.
- `authentication/`, `security/`, and `network/` are Django apps.
- `top5_api/` contains the FastAPI model service.
- `Model/Top5Model/` contains the trained Top5 model files.

## Run Order

1. Start PostgreSQL and Neo4j.
2. Start the Django backend.
3. Start the FastAPI model service.
4. Call the route that belongs to the service you want.
 
## Start The Backend

Open PowerShell in `Application/Backend`.

### 1. Activate the repo virtual environment

From `Application/Backend`:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1```

If PowerShell blocks the script, choose `Run once`.

### 2. Run Django

```powershell
python manage.py runserver
```

Expected result:

- Backend starts at `http://127.0.0.1:8000/`
- Startup check prints PostgreSQL and Neo4j connectivity status

### 3. Apply migrations if needed

If Django reports unapplied migrations, run:

```powershell
python manage.py migrate
```

## Start The Model Service

The model is served separately through FastAPI.

### 1. Run Uvicorn

From `Application/Backend`:

```powershell
..\..\.venv\Scripts\python.exe -m uvicorn top5_api.main:app --host 127.0.0.1 --port 8001
```
### 2. Verify the model service

Health check:

```powershell
Invoke-WebRequest -Uri http://127.0.0.1:8001/health -UseBasicParsing | Select-Object -ExpandProperty Content
```

Expected result:

- JSON with `status: ok`
- Model classes listed in `classes`
- Device shown as `cpu` or `cuda`

### 3. Model endpoint

Prediction endpoint:

```text
POST http://127.0.0.1:8001/predict
```

API docs:

```text
http://127.0.0.1:8001/docs
```

## What Each Service Does

- Django handles API routes under `api/auth/`, `api/security/`, and `api/network/`.
- FastAPI handles `/health` and `/predict` for the Top5 model.
- When traffic logs arrive, Django sends the flow to the FastAPI model service and stores the prediction outcome.

## Real-World Traffic Demo

Use this only on devices and networks you own or are authorized to test.

1. Start PostgreSQL and Neo4j.
2. Start Django on the laptop that will receive the live traffic.
3. Start the FastAPI model service on the same laptop, or set `MODEL_SERVICE_URL` if it runs elsewhere.
4. Install the agent on that laptop and set `Application/Agent/config.json` to point at the Django backend.
5. Run the agent with administrator/root privileges so Scapy can capture live packets.
6. Generate traffic from your second device toward the laptop.
7. Check the dashboard, `NetworkTrafficLog`, and `ThreatAlert` records to confirm the model is classifying the live flows.

## Model Files Used

- `Model/Top5Model/graphsage_top5.pt`
- `Model/Top5Model/feature_scaler.pkl`
- `Model/Top5Model/label_encoder.pkl`

## Quick Check

If everything is running correctly:

- Django responds on `http://127.0.0.1:8000/`
- `manage.py runserver` prints database connectivity success
- FastAPI responds on `http://127.0.0.1:8001/health`
- The model service loads the Top5 artifacts on startup
- Live traffic logs create prediction-backed alerts when the model classifies a flow as malicious
