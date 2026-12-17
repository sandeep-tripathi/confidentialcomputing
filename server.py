"""Runs inside the enclave: decrypts with KMS attestation, returns only a digest."""
import base64
import hashlib
import json
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

KMSTOOL = Path("/app/kmstool_enclave_cli")
VSOCK_PORT = 5000
KMS_PROXY_PORT = "8000"


@dataclass(frozen=True)
class DecryptRequest:
    region: str
    access_key_id: str
    secret_access_key: str
    session_token: str
    ciphertext_b64: str


def decrypt(req: DecryptRequest) -> bytes:
    # kmstool attaches the enclave's attestation document to the KMS call,
    # so KMS answers only if PCR0 matches the key policy.
    result = subprocess.run(
        [
            str(KMSTOOL), "decrypt",
            "--region", req.region,
            "--proxy-port", KMS_PROXY_PORT,
            "--aws-access-key-id", req.access_key_id,
            "--aws-secret-access-key", req.secret_access_key,
            "--aws-session-token", req.session_token,
            "--ciphertext", req.ciphertext_b64,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    output = result.stdout.strip()
    if result.returncode != 0 or not output.startswith("PLAINTEXT:"):
        raise RuntimeError(result.stderr.strip()[-300:] or "kmstool returned no plaintext")
    return base64.b64decode(output.split(":", 1)[1].strip())


def handle(conn: socket.socket) -> None:
    raw = b""
    while chunk := conn.recv(4096):
        raw += chunk
    try:
        plaintext = decrypt(DecryptRequest(**json.loads(raw)))
        # Replace with your real processing. The plaintext never leaves the enclave.
        reply = {"status": "ok", "sha256": hashlib.sha256(plaintext).hexdigest()}
    except Exception as exc:  # report the failure, never the secret
        reply = {"status": "error", "detail": str(exc)}
    conn.sendall(json.dumps(reply).encode())


def main() -> None:
    server = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    server.bind((socket.VMADDR_CID_ANY, VSOCK_PORT))
    server.listen()
    while True:
        conn, _ = server.accept()
        with conn:
            handle(conn)


if __name__ == "__main__":
    main()
