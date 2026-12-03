
from flask import Flask, render_template, request, jsonify, send_file
import uuid
import secrets
import string
import hashlib
import base64
import random
import json
import qrcode
import io

app = Flask(__name__)


# HOME PAGE
@app.route("/")
def home():
    return render_template("index.html")


# HEALTH CHECK
@app.route("/api/health")
def health():
    return jsonify({
        "success": True,
        "name": "GENIUS API",
        "status": "Online",
        "version": "1.0"
    })


# UUID GENERATOR
@app.route("/api/uuid")
def generate_uuid():
    return jsonify({
        "success": True,
        "uuid": str(uuid.uuid4())
    })


# PASSWORD GENERATOR
@app.route("/api/password")
def generate_password():
    try:
        length = int(request.args.get("length", 16))

        if length < 4 or length > 128:
            return jsonify({
                "success": False,
                "error": "Length must be between 4 and 128"
            }), 400

        characters = string.ascii_letters + string.digits + "!@#$%^&*"
        password = ''.join(
            secrets.choice(characters) for _ in range(length)
        )

        return jsonify({
            "success": True,
            "password": password,
            "length": length
        })

    except ValueError:
        return jsonify({"success": False, "error": "Invalid length"}), 400


# SHA256 HASH
@app.route("/api/hash", methods=["GET", "POST"])
def generate_hash():
    data = request.get_json(silent=True) or {}
    text = request.args.get("text", data.get("text", ""))

    if not text:
        return jsonify({
            "success": False,
            "error": "Please provide text"
        }), 400

    result = hashlib.sha256(str(text).encode()).hexdigest()

    return jsonify({
        "success": True,
        "algorithm": "SHA256",
        "hash": result
    })


# BASE64 ENCODE / DECODE
@app.route("/api/base64", methods=["GET", "POST"])
def base64_tool():
    data = request.get_json(silent=True) or {}

    text = request.args.get("text", data.get("text", ""))
    action = request.args.get("action", data.get("action", "encode"))

    if not text:
        return jsonify({
            "success": False,
            "error": "Please provide text"
        }), 400

    try:
        if action == "encode":
            result = base64.b64encode(
                str(text).encode()
            ).decode()

        elif action == "decode":
            result = base64.b64decode(
                str(text), validate=True
            ).decode("utf-8")

        else:
            return jsonify({
                "success": False,
                "error": "Action must be encode or decode"
            }), 400

        return jsonify({
            "success": True,
            "action": action,
            "result": result
        })

    except Exception:
        return jsonify({
            "success": False,
            "error": "Invalid Base64 input or text encoding"
        }), 400


# RANDOM NUMBER
@app.route("/api/random")
def random_number():
    try:
        minimum = int(request.args.get("min", 1))
        maximum = int(request.args.get("max", 100))

        if minimum > maximum:
            return jsonify({
                "success": False,
                "error": "Minimum cannot be greater than maximum"
            }), 400

        if maximum - minimum > 1000000000:
            return jsonify({
                "success": False,
                "error": "Range is too large"
            }), 400

        return jsonify({
            "success": True,
            "number": random.randint(minimum, maximum)
        })

    except ValueError:
        return jsonify({
            "success": False,
            "error": "Minimum and maximum must be integers"
        }), 400


# JSON VALIDATOR
@app.route("/api/json", methods=["GET", "POST"])
def json_tool():
    data = request.get_json(silent=True) or {}

    raw_json = request.args.get("text")

    if raw_json is None:
        raw_json = data.get("text")

    if raw_json is None:
        return jsonify({
            "success": False,
            "error": "Please provide JSON text"
        }), 400

    try:
        parsed = json.loads(raw_json)

        return jsonify({
            "success": True,
            "valid": True,
            "formatted": json.dumps(parsed, indent=4)
        })

    except (ValueError, TypeError):
        return jsonify({
            "success": True,
            "valid": False,
            "error": "Invalid JSON"
        })


# QR CODE GENERATOR
@app.route("/api/qr")
def generate_qr():
    text = request.args.get("text", "")

    if not text:
        return jsonify({
            "success": False,
            "error": "Please provide text"
        }), 400

    if len(text) > 2000:
        return jsonify({
            "success": False,
            "error": "Text is too long"
        }), 400

    qr = qrcode.make(text)

    image_buffer = io.BytesIO()
    qr.save(image_buffer, format="PNG")
    image_buffer.seek(0)

    return send_file(
        image_buffer,
        mimetype="image/png",
        download_name="genius-qr.png"
    )


# ERROR HANDLER
@app.errorhandler(404)
def not_found(error):
    return jsonify({
        "success": False,
        "error": "Endpoint not found"
    }), 404




@app.route("/sitemap.xml")
def sitemap():
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>https://genius-api-ml76.onrender.com/</loc></url>
</urlset>"""
    return app.response_class(xml, mimetype="application/xml")


from tools_extra import extra
app.register_blueprint(extra)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)


