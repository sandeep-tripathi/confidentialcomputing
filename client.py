"""Runs on the parent instance: forwards role credentials and ciphertext to the enclave."""
import json
import socket
import sys
import urllib.request
from pathlib import Path

ENCLAVE_CID = 16
ENCLAVE_PORT = 5000
REGION = "eu-central-1"
IMDS = "http://169.254.169.254/latest"


def imds_get(path: str, token: str) -> str:
    req = urllib.request.Request(f"{IMDS}/{path}", headers={"X-aws-ec2-metadata-token": token})
    with urllib.request.urlopen(req, timeout=2) as resp:
        return resp.read().decode()


def role_credentials() -> dict[str, str]:
    # The enclave has no network, so the parent fetches IMDSv2 credentials for it.
    token_req = urllib.request.Request(
        f"{IMDS}/api/token",
        method="PUT",
        headers={"X-aws-ec2-metadata-token-ttl-seconds": "300"},
    )
    with urllib.request.urlopen(token_req, timeout=2) as resp:
        token = resp.read().decode()
    role = imds_get("meta-data/iam/security-credentials/", token).strip()
    return json.loads(imds_get(f"meta-data/iam/security-credentials/{role}", token))


def main(ciphertext_file: Path) -> None:
    creds = role_credentials()
    payload = {
        "region": REGION,
        "access_key_id": creds["AccessKeyId"],
        "secret_access_key": creds["SecretAccessKey"],
        "session_token": creds["Token"],
        "ciphertext_b64": ciphertext_file.read_text().strip(),
    }
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as sock:
        sock.connect((ENCLAVE_CID, ENCLAVE_PORT))
        sock.sendall(json.dumps(payload).encode())
        sock.shutdown(socket.SHUT_WR)  # tells the enclave the request is complete
        reply = b""
        while chunk := sock.recv(4096):
            reply += chunk
    print(json.loads(reply))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
