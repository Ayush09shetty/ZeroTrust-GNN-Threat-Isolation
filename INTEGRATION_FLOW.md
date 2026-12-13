# AI Model, Backend, and Frontend Integration Flow

## Short Answer

Connect the **AI model to the backend first**. The backend should be the integration hub, and the frontend should consume backend APIs last.

Why this order:

1. The model is the source of truth for prediction logic.
2. The backend can normalize inputs, call the model, store results, and expose one stable API.
3. The frontend should only render data and send user actions; it should not talk to the model directly.

## Recommended Order

### 1. Model -> Backend

Create a backend inference layer first.

- Load the trained model artifact from `Model/`.
- Add a prediction endpoint in Django, such as `/api/model/predict` or `/api/security/predict-threat`.
- Define one request format and one response format.
- Save predictions, alerts, and scores in the backend database or graph store.

This is the most important connection because everything else depends on a stable prediction API.

### 2. Backend -> Data Stores

Wire the backend to the persistence layer before the UI depends on live data.

- Store network flow records.
- Store threat alerts and isolation commands.
- Update device and topology records.
- If needed, push graph updates into Neo4j.

### 3. Frontend -> Backend

Once the backend API is stable, connect the frontend.

- Fetch dashboards, devices, flows, alerts, and agent status from backend endpoints.
- Send login, isolation, and admin actions through the backend.
- Keep the frontend unaware of model internals and file formats.

## Suggested Runtime Flow

```mermaid
flowchart LR
    A[Frontend Dashboard] --> B[Django Backend API]
    C[Network Agent / Telemetry] --> B
    B --> D[AI Model Inference]
    D --> B
    B --> E[(Database / Neo4j)]
    B --> F[Threat Alerts / Isolation Commands]
    E --> A
    F --> A
```

## Practical Flow For This Project

1. The frontend calls the backend API.
2. The backend receives network flow or device data.
3. The backend prepares features and calls the AI model.
4. The model returns a prediction, score, or class label.
5. The backend stores the result and creates alerts if needed.
6. The frontend reads the updated results from the backend.

## Live Traffic Demo

Use this flow when you want to prove the model on real network traffic between two authorized devices:

1. Run the Django backend and the FastAPI model service on the target laptop.
2. Start the agent on that same laptop with a valid backend URL and API key.
3. Run the agent with administrator/root privileges so packet capture can see live traffic.
4. Generate traffic from another device that reaches the target laptop over the network.
5. The agent captures packets, aggregates them into flows, and posts them to the backend.
6. The backend stores each flow, sends it to the model service, and creates a threat alert when the model predicts a malicious class.

Important notes:

- Capture only on devices and networks you own or are explicitly authorized to test.
- If you want deterministic capture, set the sniffer interface to the correct network adapter on the laptop.
- The model service currently listens on `http://127.0.0.1:8001` by default, but the URL can be overridden with `MODEL_SERVICE_URL`.

## What Each Layer Should Own

### Model

- Feature preparation rules.
- Inference and prediction scoring.
- Threshold logic for benign vs malicious decisions.

### Backend

- Authentication and authorization.
- API endpoints.
- Data validation.
- Model loading and prediction orchestration.
- Alert creation, isolation actions, and storage.

### Frontend

- Login and session handling.
- Dashboard rendering.
- Tables, charts, and status indicators.
- Action buttons for isolate, release, refresh, and view details.

## First API To Build

If you want the smallest useful integration, build this first:

- `POST /api/model/predict`

Example request:

```json
{
  "src_ip": "192.168.1.10",
  "dst_ip": "192.168.1.20",
  "protocol": "TCP",
  "features": {
    "flow_duration": 1234,
    "total_fwd_packets": 10,
    "total_bwd_packets": 8
  }
}
```

Example response:

```json
{
  "prediction": "malicious",
  "score": 0.94,
  "label": "DDoS",
  "action": "alert"
}
```

## Build Checklist

- [ ] Add backend inference wrapper around the trained model.
- [ ] Create one prediction endpoint.
- [ ] Save prediction results in backend storage.
- [ ] Connect frontend dashboard cards and tables to backend APIs.
- [ ] Add alert and isolation actions after prediction is stable.
- [ ] Validate the live flow on a real laptop using packet capture and a second test device.

## Recommended Next Step

Start by defining the backend prediction contract, then connect the frontend to that API. Do not let the frontend load the model directly.