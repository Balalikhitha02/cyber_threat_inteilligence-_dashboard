# backend/app.py  — Final Fixed Version with MongoDB + JSON serialization
import json, time
from flask import Flask, request, jsonify, render_template
import requests
from pymongo import MongoClient
from bson import ObjectId  # for serialization if needed
from pathlib import Path

# Initialize Flask app
app = Flask(__name__, static_folder="static", template_folder="templates")

# Load config.json
BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"

if not CONFIG_PATH.exists():
    raise FileNotFoundError("Missing config.json — please create it with API keys")

with open(CONFIG_PATH) as f:
    cfg = json.load(f)

VT_KEY = cfg.get("VIRUSTOTAL_API_KEY")
ABUSE_KEY = cfg.get("ABUSEIPDB_API_KEY")
MONGO_URI = cfg.get("MONGO_URI", "mongodb://localhost:27017/")
PORT = cfg.get("APP_PORT", 5000)

# Connect to MongoDB
client = MongoClient(MONGO_URI)
db = client["cyber_threat_intel"]
collection = db["lookups"]

# -----------------------------
# Custom JSON encoder for ObjectId
# -----------------------------
class JSONEncoder(json.JSONEncoder):
    """Ensures MongoDB ObjectIds can be JSON serialized"""
    def default(self, o):
        if isinstance(o, ObjectId):
            return str(o)
        return json.JSONEncoder.default(self, o)

# -----------------------------
# Routes
# -----------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/lookup")
def lookup():
    ip = request.args.get("ip")
    if not ip:
        return jsonify({"error": "Missing ?ip parameter"}), 400

    result = {
        "ip": ip,
        "timestamp": int(time.time()),
        "sources": {}
    }

    # --- VirusTotal API ---
    try:
        vt_url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        vt_headers = {"x-apikey": VT_KEY}
        vt_resp = requests.get(vt_url, headers=vt_headers, timeout=10)
        if vt_resp.status_code == 200:
            result["sources"]["virustotal"] = vt_resp.json()
        else:
            result["sources"]["virustotal"] = {"error": f"VT returned {vt_resp.status_code}"}
    except Exception as e:
        result["sources"]["virustotal"] = {"error": str(e)}

    # --- AbuseIPDB API ---
    try:
        abuse_url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": ABUSE_KEY, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        abuse_resp = requests.get(abuse_url, headers=headers, params=params, timeout=10)
        if abuse_resp.status_code == 200:
            result["sources"]["abuseipdb"] = abuse_resp.json()
        else:
            result["sources"]["abuseipdb"] = {"error": f"AbuseIPDB returned {abuse_resp.status_code}"}
    except Exception as e:
        result["sources"]["abuseipdb"] = {"error": str(e)}

    # --- Save to MongoDB ---
    insert_result = collection.insert_one(result)
    result["_id"] = str(insert_result.inserted_id)

    # --- Return clean JSON ---
    return app.response_class(
        response=json.dumps(result, cls=JSONEncoder, indent=2),
        status=200,
        mimetype="application/json"
    )


@app.route("/api/recent")
def recent():
    """Return last 20 lookups"""
    docs = list(collection.find().sort("timestamp", -1).limit(20))
    return app.response_class(
        response=json.dumps(docs, cls=JSONEncoder, indent=2),
        status=200,
        mimetype="application/json"
    )

# -----------------------------
# Main entry
# -----------------------------
if __name__ == "__main__":
    print(f"\n🚀 Flask CTI Dashboard running on http://127.0.0.1:{PORT}\n")
    app.run(host="127.0.0.1", port=PORT, debug=True)
