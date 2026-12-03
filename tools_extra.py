

from flask import Blueprint, request, jsonify
import socket
import ssl
import re
import hashlib
import base64
import json
import ipaddress
from urllib.parse import urlparse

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
        return jsonify(success=False, error="Enter a valid public domain"), 400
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
        return jsonify(success=False, error="Invalid domain"), 400
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as secure:
                cert = secure.getpeercert()
                return jsonify(
                    success=True,
                    domain=domain,
                    tls_version=secure.version(),
                    issuer=dict(x[0] for x in cert.get("issuer", [])),
                    expires=cert.get("notAfter"),
                    verified=True
                )
    except Exception:
        return jsonify(success=False, error="SSL connection or verification failed"), 400


@extra.route("/api/jwt")
def jwt_decode():
    token = get_input("token")
    parts = token.split(".")
    if len(parts) != 3:
        return jsonify(success=False, error="JWT must contain three parts"), 400

    def decode_part(part):
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part.encode()).decode("utf-8"))

    try:
        return jsonify(
            success=True,
            header=decode_part(parts[0]),
            payload=decode_part(parts[1]),
            signature_present=bool(parts[2]),
            warning="Decoded locally only. Signature NOT verified."
        )
    except Exception:
        return jsonify(success=False, error="Invalid JWT format"), 400


@extra.route("/api/hash-identify")
def hash_identify():
    value = get_input("hash")
    if not value:
        return jsonify(success=False, error="Enter a hash"), 400

    candidates = {
        32: ["MD5", "NTLM"],
        40: ["SHA-1"],
        56: ["SHA-224"],
        64: ["SHA-256"],
        96: ["SHA-384"],
        128: ["SHA-512"]
    }

    if not re.fullmatch(r"[A-Fa-f0-9]+", value):
        return jsonify(success=True, candidates=["Unknown format"])

    return jsonify(
        success=True,
        length=len(value),
        candidates=candidates.get(len(value), ["Unknown hash format"]),
        note="Length-based guess only."
    )


@extra.route("/api/security-headers")
def security_headers():
    import urllib.request
    import urllib.error

    value = get_input("url")
    try:
        parsed = urlparse(value)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError()

        domain = parsed.hostname
        if not valid_domain(domain):
            raise ValueError()

        addresses = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
        for item in addresses:
            ip = ipaddress.ip_address(item[4][0])
            if not ip.is_global:
                return jsonify(success=False, error="Private or non-public IP blocked"), 400

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(
            NoRedirect,
            urllib.request.HTTPSHandler(context=ssl.create_default_context())
        )
        req = urllib.request.Request(
            value,
            headers={"User-Agent": "GENIUS-Security-Header-Checker"},
            method="GET"
        )

        try:
            response = opener.open(req, timeout=7)
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                return jsonify(success=False, error="Redirect blocked for safety"), 400
            response = exc

        with response:
            received = response.headers
            names = [
                "Content-Security-Policy",
                "Strict-Transport-Security",
                "X-Content-Type-Options",
                "X-Frame-Options",
                "Referrer-Policy",
                "Permissions-Policy"
            ]
            results = {
                name: received.get(name, "Missing")
                for name in names
            }
            present = sum(v != "Missing" for v in results.values())

            return jsonify(
                success=True,
                url=value,
                status_code=response.status,
                headers=results,
                present=present,
                missing=len(names) - present,
                note="Header presence check only; values need manual security review."
            )

    except ValueError:
        return jsonify(success=False, error="Enter a valid public HTTPS URL"), 400
    except Exception:
        return jsonify(success=False, error="Website connection or security check failed"), 400


@extra.route("/api/url-parse")
def url_parse():
    value = get_input("url")
    try:
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError()
        return jsonify(
            success=True,
            scheme=parsed.scheme,
            hostname=parsed.hostname,
            port=parsed.port,
            path=parsed.path,
            query=parsed.query,
            secure=parsed.scheme == "https"
        )
    except Exception:
        return jsonify(success=False, error="Enter a valid HTTP or HTTPS URL"), 400


@extra.route("/api/ip-validate")
def ip_validate():
    value = get_input("ip")
    try:
        address = ipaddress.ip_address(value)
        return jsonify(
            success=True,
            ip=str(address),
            version=address.version,
            is_private=address.is_private,
            is_global=address.is_global,
            is_loopback=address.is_loopback
        )
    except ValueError:
        return jsonify(success=False, error="Invalid IP address"), 400


@extra.route("/api/domain-validate")
def domain_validate():
    domain = get_input("domain").rstrip(".")
    return jsonify(
        success=True,
        domain=domain,
        valid=valid_domain(domain)
    )


@extra.route("/api/subnet")
def subnet_calculator():
    value = get_input("network")
    try:
        network = ipaddress.ip_network(value, strict=False)
        return jsonify(
            success=True,
            network=str(network),
            version=network.version,
            netmask=str(network.netmask),
            broadcast=str(network.broadcast_address),
            total_addresses=network.num_addresses,
            prefix_length=network.prefixlen
        )
    except ValueError:
        return jsonify(success=False, error="Invalid network or CIDR"), 400


@extra.route("/api/port-validate")
def port_validate():
    try:
        port = int(get_input("port"))
        if not 1 <= port <= 65535:
            raise ValueError()
        return jsonify(success=True, port=port, valid=True)
    except ValueError:
        return jsonify(success=False, error="Port must be between 1 and 65535"), 400


@extra.route("/api/hash-text")
def hash_text():
    value = get_input("text")
    algorithm = get_input("algorithm").lower() or "sha256"
    allowed = ("sha1", "sha224", "sha256", "sha384", "sha512")
    if algorithm not in allowed:
        return jsonify(success=False, error="Unsupported algorithm"), 400
    if not value:
        return jsonify(success=False, error="Enter text"), 400
    result = hashlib.new(algorithm, value.encode()).hexdigest()
    return jsonify(success=True, algorithm=algorithm.upper(), hash=result)


@extra.route("/api/base64-url")
def base64_url():
    value = get_input("text")
    action = get_input("action") or "encode"
    try:
        if action == "encode":
            result = base64.urlsafe_b64encode(value.encode()).decode()
        elif action == "decode":
            result = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode()
        else:
            raise ValueError()
        return jsonify(success=True, action=action, result=result)
    except Exception:
        return jsonify(success=False, error="Invalid input or action"), 400

