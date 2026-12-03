from flask import Blueprint, request, jsonify
import socket
import ssl
import re
import hashlib
import base64
import json

extra = Blueprint("extra", __name__)

def get_input(name):
    data = request.get_json(silent=True) or {}
    return str(request.args.get(name, data.get(name, ""))).strip()

def valid_domain(domain):
    if not domain or len(domain) > 253:
        return False
    domain = domain.rstrip(".")
    return bool(re.fullmatch(
        r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}",
        domain
    ))

@extra.route("/api/dns")
def dns_lookup():
    domain = get_input("domain").rstrip(".")
    if not valid_domain(domain):
        return jsonify(success=False, error="Enter a valid public domain name"), 400

    try:
        results = socket.getaddrinfo(domain, None)
        addresses = sorted(set(item[4][0] for item in results))
        return jsonify(success=True, domain=domain, addresses=addresses)
    except socket.gaierror:
        return jsonify(success=False, error="DNS lookup failed"), 404

@extra.route("/api/ssl")
def ssl_check():
    domain = get_input("domain").rstrip(".")
    if not valid_domain(domain):
        return jsonify(success=False, error="Enter a valid public domain name"), 400

    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as secure:
                cert = secure.getpeercert()
                return jsonify(
                    success=True,
                    domain=domain,
                    tls_version=secure.version(),
                    subject=dict(x[0] for x in cert.get("subject", [])),
                    issuer=dict(x[0] for x in cert.get("issuer", [])),
                    expires=cert.get("notAfter"),
                    verified=True
                )
    except Exception as exc:
        return jsonify(success=False, error=str(exc)), 400

@extra.route("/api/jwt")
def jwt_decode():
    token = get_input("token")
    parts = token.split(".")
    if len(parts) != 3:
        return jsonify(success=False, error="JWT must contain three parts"), 400

    def decode_part(part):
        part += "=" * (-len(part) % 4)
        raw = base64.urlsafe_b64decode(part.encode())
        return json.loads(raw.decode("utf-8"))

    try:
        header = decode_part(parts[0])
        payload = decode_part(parts[1])
        return jsonify(
            success=True,
            header=header,
            payload=payload,
            signature_present=bool(parts[2]),
            warning="Decoded locally only. Signature NOT verified."
        )
    except Exception:
        return jsonify(success=False, error="Invalid JWT format or JSON"), 400

@extra.route("/api/hash-identify")
def hash_identify():
    value = get_input("hash")
    if not value:
        return jsonify(success=False, error="Enter a hash first"), 400

    length = len(value)
    candidates = {
        32: ["MD5", "NTLM"],
        40: ["SHA-1"],
        56: ["SHA-224"],
        64: ["SHA-256"],
        96: ["SHA-384"],
        128: ["SHA-512"]
    }

    if not re.fullmatch(r"[A-Fa-f0-9]+", value):
        return jsonify(success=True, length=length,
                       candidates=["Unknown / non-hex format"])

    return jsonify(
        success=True,
        length=length,
        candidates=candidates.get(length, ["Unknown hash format"]),
        note="Length-based guess only; hash type cannot be confirmed from length alone."
    )
