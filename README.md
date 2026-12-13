# GNN Project

This repository contains a network monitoring and intrusion detection system built with:

- A Django backend for authentication, network data, security data, and dashboard APIs
- A FastAPI model service for Top5 GraphSAGE inference
- A React + Vite frontend for the operator dashboard
- Pretrained GraphSAGE model artifacts under `Model/`

## Project Layout

- `Application/Backend/` contains the Django API and model service run guide
- `Application/pbl prototype/network-monitor/frontend/` contains the React frontend
- `Application/Agent/` contains the network agent that communicates with the backend
- `Model/` contains the trained model files and evaluation artifacts
- `Dataset/` contains the CICIDS 2017 CSV datasets used for training and analysis

## Quick Start

1. Start PostgreSQL and Neo4j.
2. Start the Django backend from `Application/Backend/`.
3. Start the FastAPI model service from `Application/Backend/`.
4. Start the frontend from `Application/pbl prototype/network-monitor/frontend/`.

## Backend

See [Application/Backend/README.md](Application/Backend/README.md) for full run instructions, environment variables, and model service commands.

## Frontend

The frontend uses the Django API through `/api` in development. See `Application/pbl prototype/network-monitor/frontend/` for the Vite app, and run it with:

```powershell
npm install
npm run dev
```

## Agent

The agent settings live in `Application/Agent/`. Its backend URL is configured in `Application/Agent/config.json`.

## Notes

- The Django backend listens on `http://127.0.0.1:8000/`
- The FastAPI model service listens on `http://127.0.0.1:8001/`
- The frontend proxies `/api` to the Django backend during development 