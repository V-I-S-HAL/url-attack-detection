from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import joblib
import numpy as np
import re
import sqlite3
import requests
from datetime import datetime

app = FastAPI()

# ===========================
# LOAD MODEL
# ===========================
model = joblib.load("url_model.pkl")

# ===========================
# DATABASE SETUP
# ===========================
def init_db():
    conn = sqlite3.connect("scan_logs.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            ml_score REAL,
            rule_score REAL,
            google_safe_score REAL,
            final_score REAL,
            prediction TEXT,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ===========================
# REQUEST MODEL
# ===========================
class URLRequest(BaseModel):
    url: str

# ===========================
# FEATURE EXTRACTION
# ===========================
def extract_features(url):

    return np.array([[
        len(url),
        url.count('.'),
        url.count('-'),
        url.count('@'),
        1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0,
        sum(c.isdigit() for c in url) / len(url)
    ]])

# ===========================
# RULE BASED ENGINE
# ===========================
def rule_based_score(url):

    score = 0

    suspicious_words = ["login", "verify", "update", "bank", "secure", "account"]

    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score += 30

    if url.count('.') > 4:
        score += 10

    if sum(c.isdigit() for c in url) / len(url) > 0.3:
        score += 10

    for word in suspicious_words:
        if word in url.lower():
            score += 5

    return min(score, 100)

# ===========================
# GOOGLE SAFE BROWSING
# ===========================
def google_safe_browsing_check(url):

    API_KEY = "AQ.Ab8RN6I5oLNxBX8TcIW1Rm_FrDAtxgXHXlUTLx81A-JvA4QR7g"

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}"

    payload = {
        "client": {
            "clientId": "url-attack-detection",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    response = requests.post(endpoint, json=payload)

    if response.status_code != 200:
        return 0

    result = response.json()

    if "matches" in result:
        return 80

    return 0

# ===========================
# PREDICTION ENDPOINT
# ===========================
@app.post("/predict")
def predict(request: URLRequest):

    url = request.url

    features = extract_features(url)

    ml_prob = model.predict_proba(features)[0][1] * 100
    rule_score = rule_based_score(url)
    google_score = google_safe_browsing_check(url)

    final_score = (
        (ml_prob * 0.6) +
        (rule_score * 0.2) +
        (google_score * 0.2)
    )

    prediction = "Phishing ⚠️" if final_score >= 60 else "Legitimate ✅"

    # Log to database
    conn = sqlite3.connect("scan_logs.db")
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO scans (url, ml_score, rule_score, google_safe_score, final_score, prediction, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        url,
        round(ml_prob, 2),
        rule_score,
        google_score,
        round(final_score, 2),
        prediction,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))
    conn.commit()
    conn.close()

    return {
        "url": url,
        "ml_score": round(ml_prob, 2),
        "rule_score": rule_score,
        "google_safe_score": google_score,
        "final_risk_score": round(final_score, 2),
        "prediction": prediction
    }

# ===========================
# HISTORY ENDPOINT
# ===========================
@app.get("/history")
def history():

    conn = sqlite3.connect("scan_logs.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10")
    rows = cursor.fetchall()
    conn.close()

    return {
        "recent_scans": [
            {
                "id": r[0],
                "url": r[1],
                "final_score": r[5],
                "prediction": r[6],
                "timestamp": r[7]
            } for r in rows
        ]
    }

# ===========================
# ANALYTICS ENDPOINT
# ===========================
@app.get("/analytics")
def analytics():

    conn = sqlite3.connect("scan_logs.db")
    cursor = conn.cursor()

    cursor.execute("SELECT timestamp, final_score FROM scans ORDER BY id DESC LIMIT 20")
    scores = cursor.fetchall()
    conn.close()

    return {
        "risk_trend": scores[::-1]
    }

# ===========================
# DASHBOARD
# ===========================
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Hybrid URL Attack Detection</title>
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <style>
            body { font-family: Arial; padding: 40px; background: #f4f6f8; }
            input { padding: 10px; width: 400px; }
            button { padding: 10px 20px; margin-left: 10px; }
            .card { margin-top: 20px; padding: 20px; background: white; border-radius: 8px; }
            .risk-bar { height: 20px; background: #ddd; border-radius: 10px; overflow: hidden; }
            .risk-fill { height: 100%; transition: width 0.5s; }
            table { margin-top: 20px; width: 100%; background: white; }
            th, td { padding: 8px; border: 1px solid #ddd; }
        </style>
    </head>
    <body>

        <h1>🔐 Hybrid URL Attack Detection</h1>

        <input type="text" id="urlInput" placeholder="Enter URL here..." />
        <button onclick="scanURL()">Scan</button>

        <div class="card" id="resultBox"></div>

        <h2>Risk Trend</h2>
        <canvas id="riskChart"></canvas>

        <script>
            async function scanURL() {
                const url = document.getElementById("urlInput").value;

                const response = await fetch("/predict", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({url: url})
                });

                const data = await response.json();

                let color = data.final_risk_score >= 60 ? "red" : "green";

                document.getElementById("resultBox").innerHTML =
                    `<h3 style="color:${color}">${data.prediction}</h3>
                     <p>Final Risk Score: ${data.final_risk_score}</p>
                     <div class="risk-bar">
                        <div class="risk-fill" style="background:${color}; width:${data.final_risk_score}%"></div>
                     </div>`;

                loadAnalytics();
            }

            async function loadAnalytics() {
                const response = await fetch("/analytics");
                const data = await response.json();

                const labels = data.risk_trend.map(x => x[0]);
                const scores = data.risk_trend.map(x => x[1]);

                const ctx = document.getElementById("riskChart").getContext("2d");

                new Chart(ctx, {
                    type: "line",
                    data: {
                        labels: labels,
                        datasets: [{
                            label: "Risk Score",
                            data: scores,
                            borderColor: "red",
                            fill: false
                        }]
                    }
                });
            }

            loadAnalytics();
        </script>

    </body>
    </html>
    """