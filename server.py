# server.py
import asyncio
import json
import os
import uuid
from typing import Dict, Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, UploadFile, File, Header, HTTPException
from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn
from datetime import datetime

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = FastAPI(title="AirDrop - FastAPI transport (secure, E2E encrypted)")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory="static"), name="static")

# In-memory stores (simple prototype)
clients: Dict[str, WebSocket] = {}           # client_id -> websocket
pubkeys: Dict[str, str] = {}               # client_id -> base64 public key (JWK or raw)
pending_messages: Dict[str, list] = {}     # client_id -> list of pending binary messages

# Simple health/serve client
@app.get("/")
async def index():
    return HTMLResponse(open("static/index.html", "r", encoding="utf-8").read())

@app.get("/pubkey/{client_id}")
async def get_pubkey(client_id: str):
    pk = pubkeys.get(client_id)
    if not pk:
        raise HTTPException(status_code=404, detail="client not found")
    return {"client_id": client_id, "public_key": pk}

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    client_id = None
    try:
        # First message expected to be registration JSON with {type:'register', client_id, public_key}
        reg_raw = await ws.receive_text()
        reg = json.loads(reg_raw)
        if reg.get("type") != "register":
            await ws.send_text(json.dumps({"type": "error", "message": "first message must be register"}))
            await ws.close()
            return
        client_id = reg["client_id"]
        public_key = reg["public_key"]
        clients[client_id] = ws
        pubkeys[client_id] = public_key

        # Server-observed client IP (from connection scope)
        client_host = ws.client.host if ws.client else "unknown"
        await ws.send_text(json.dumps({
            "type": "registered",
            "client_id": client_id,
            "observed_ip": client_host
        }))

        # deliver any pending messages
        pending = pending_messages.get(client_id, [])
        for payload in pending:
            # payload is bytes or JSON-ready; we forward as-is
            await ws.send_bytes(payload)
        pending_messages[client_id] = []

        while True:
            msg = await ws.receive()
            if msg.get("type") == "websocket.disconnect":
                break
            # Support text control messages
            if msg.get("type") == "websocket.receive":
                if "text" in msg:
                    data = json.loads(msg["text"])
                    # simple echo or ping handling
                    if data.get("type") == "list":
                        await ws.send_text(json.dumps({
                            "type": "clients",
                            "clients": list(pubkeys.keys())
                        }))
                    elif data.get("type") == "who":
                        await ws.send_text(json.dumps({"type": "who", "observed_ip": client_host}))
                    else:
                        # ignore
                        pass
                elif "bytes" in msg:
                    # For raw bytes from sender: binary forward is simplified
                    # binary payload here will be forwarded to recipient based on an enveloping header (see /transfer)
                    # But we do not expect clients to send raw binary here in this prototype
                    pass

    except WebSocketDisconnect:
        pass
    finally:
        if client_id:
            clients.pop(client_id, None)
            # keep pubkey for future offline transfers (optional)
            # pubkeys.pop(client_id, None)

class TransferResult(BaseModel):
    transfer_id: str
    status: str

@app.post("/transfer", response_model=TransferResult)
async def transfer_endpoint(request: Request, x_to: str = Header(..., alias="X-To"), x_from: str = Header(..., alias="X-From")):
    """
    Receives an encrypted chunk (binary) in the request body and forwards it to the recipient if online.
    The body is opaque to the server (E2E encrypted). Server will attach observed IP and a minimal envelope
    when forwarding, but it does not inspect the payload.
    """
    # read the raw body (encrypted blob)
    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="empty body")

    # Log minimal info (server-observed IP)
    client_host = request.client.host if request.client else "unknown"
    ts = datetime.utcnow().isoformat() + "Z"
    transfer_id = str(uuid.uuid4())

    envelope = {
        "envelope": "airdrop-chunk",
        "transfer_id": transfer_id,
        "from": x_from,
        "to": x_to,
        "observed_server_ip": client_host,
        "server_timestamp": ts,
    }
    # send envelope as a small JSON header first, then the raw encrypted body as bytes:
    payload_to_send = json.dumps(envelope).encode("utf-8") + b"\n--AIRDROP-BOUNDARY--\n" + body

    recipient_ws = clients.get(x_to)
    if recipient_ws:
        try:
            await recipient_ws.send_bytes(payload_to_send)
            return TransferResult(transfer_id=transfer_id, status="forwarded")
        except Exception as e:
            # if send fails, store pending for later (simple)
            pending_messages.setdefault(x_to, []).append(payload_to_send)
            return TransferResult(transfer_id=transfer_id, status="stored_pending")
    else:
        # store pending for recipient to fetch later
        pending_messages.setdefault(x_to, []).append(payload_to_send)
        return TransferResult(transfer_id=transfer_id, status="stored_pending")

@app.get("/pending/{client_id}")
async def fetch_pending(client_id: str):
    pending = pending_messages.get(client_id, [])
    # Return as list of base64-encoded strings to keep safe for JSON
    import base64
    encoded = [base64.b64encode(p).decode("ascii") for p in pending]
    pending_messages[client_id] = []
    return {"client_id": client_id, "count": len(encoded), "messages": encoded}

# Optional: serve stored file (if you implement fallback storage)
@app.get("/download/{filename}")
async def download(filename: str):
    path = os.path.join(UPLOAD_DIR, filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="file not found")
    return FileResponse(path)

if __name__ == "__main__":
    uvicorn.run("server:app", host="0.0.0.0", port=8000, reload=True)
