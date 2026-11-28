from flask import Flask, render_template_string, request, redirect, url_for
import sqlite3
import hashlib
import secrets
from datetime import datetime
from ai_engine import evaluate_transaction_risk

app = Flask(__name__)
DB_PATH = "security_logs.db"

# Store pending OTP challenges in memory for demonstration
pending_otps = {}

def init_db():
    """Initializes the SQLite database for transaction security logs."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            cardholder TEXT,
            masked_card TEXT,
            card_token TEXT,
            amount REAL,
            location TEXT,
            device_status TEXT,
            risk_score INTEGER,
            status TEXT
        )
    ''')
    conn.commit()
    conn.close()

def tokenize_card(card_number):
    """Applies SHA-256 hashing and masking to protect sensitive card data."""
    clean_num = card_number.replace(" ", "").replace("-", "")
    masked = "**** **** **** " + clean_num[-4:] if len(clean_num) >= 4 else "****"
    # Generate cryptographic token using SHA-256 + salt
    token = hashlib.sha256((clean_num + "CardGuard_Salt_2026").encode()).hexdigest()[:16].upper()
    return masked, f"TKN-{token}"

HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>CardGuard AI | Cyber Transaction Protection</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 20px; }
        .container { max-width: 1100px; margin: auto; }
        .header { text-align: center; padding-bottom: 20px; border-bottom: 1px solid #334155; }
        .header h1 { color: #38bdf8; margin: 0; }
        .grid { display: grid; grid-template-columns: 1fr 1.6fr; gap: 25px; margin-top: 25px; }
        .card { background: #1e293b; padding: 20px; border-radius: 10px; border: 1px solid #334155; }
        h2 { margin-top: 0; color: #e2e8f0; font-size: 1.2rem; border-bottom: 1px solid #334155; padding-bottom: 10px; }
        label { display: block; margin: 10px 0 5px; font-size: 0.9rem; color: #94a3b8; }
        input, select { width: 100%; padding: 10px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #fff; box-sizing: border-box; }
        button { width: 100%; padding: 12px; margin-top: 15px; background: #0284c7; color: white; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; }
        button:hover { background: #0369a1; }
        .alert { padding: 15px; border-radius: 8px; margin-bottom: 20px; font-weight: bold; }
        .alert-safe { background: #064e3b; border: 1px solid #10b981; color: #a7f3d0; }
        .alert-warn { background: #78350f; border: 1px solid #f59e0b; color: #fde68a; }
        .alert-block { background: #7f1d1d; border: 1px solid #ef4444; color: #fecaca; }
        table { width: 100%; border-collapse: collapse; font-size: 0.85rem; margin-top: 10px; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #334155; }
        th { color: #38bdf8; }
        .badge { padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 0.75rem; }
        .approved { background: #059669; color: white; }
        .blocked { background: #dc2626; color: white; }
        .otp-box { background: #1e1b4b; border: 2px solid #6366f1; padding: 15px; border-radius: 8px; margin-top: 15px; }
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>🛡️ CardGuard AI — Credit Card Protection System</h1>
        <p style="color: #94a3b8;">Real-Time AI Anomaly Detection & Cryptographic Tokenization Engine</p>
    </div>

    {% if message %}
        <div class="alert {{ alert_class }}">{{ message }}</div>
    {% endif %}

    <div class="grid">
        <!-- Student 1 & 2 Payment Simulation Portal -->
        <div class="card">
            <h2>💳 Simulated Payment Gateway</h2>
            <form method="POST" action="/process">
                <label>Cardholder Name</label>
                <input type="text" name="cardholder" value="Ali Hassan" required>

                <label>Card Number (Will be Hashed & Tokenized)</label>
                <input type="text" name="card_number" value="4532 8910 3412 7789" maxlength="19" required>

                <label>Transaction Amount ($ USD)</label>
                <input type="number" name="amount" value="75" step="0.01" required>

                <label>Transaction Hour (0 - 23)</label>
                <input type="number" name="hour" value="14" min="0" max="23" required>

                <label>Location / IP Origin</label>
                <select name="is_foreign">
                    <option value="0">Home Country (Normal)</option>
                    <option value="1">Foreign Country (Unusual IP)</option>
                </select>

                <label>Device Fingerprint</label>
                <select name="is_new_device">
                    <option value="0">Trusted Device</option>
                    <option value="1">New / Unrecognized Device</option>
                </select>

                <button type="submit">Verify & Process Payment</button>
            </form>

            {% if otp_challenge %}
            <div class="otp-box">
                <h3 style="margin-top:0; color:#a5b4fc;">🔐 Step-Up 2FA Required</h3>
                <p style="font-size:0.85rem;">Suspicious activity detected (Risk: {{ otp_challenge.risk }}%). Enter the simulated SMS OTP code: <strong>{{ otp_challenge.code }}</strong></p>
                <form method="POST" action="/verify_otp">
                    <input type="hidden" name="tx_id" value="{{ otp_challenge.tx_id }}">
                    <input type="text" name="user_otp" placeholder="Enter 6-digit OTP" required>
                    <button type="submit" style="background:#4f46e5;">Verify OTP</button>
                </form>
            </div>
            {% endif %}
        </div>

        <!-- Security Operations Center (SOC) Dashboard -->
        <div class="card">
            <h2>📊 Live Security & AI Audit Logs</h2>
            <table>
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Card (Masked)</th>
                        <th>Security Token</th>
                        <th>Amount</th>
                        <th>AI Risk</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    {% for row in logs %}
                    <tr>
                        <td>{{ row[1] }}</td>
                        <td>{{ row[3] }}</td>
                        <td style="font-family:monospace; color:#38bdf8;">{{ row[4] }}</td>
                        <td>${{ "%.2f"|format(row[5]) }}</td>
                        <td><strong>{{ row[8] }}%</strong></td>
                        <td>
                            {% if 'APPROVED' in row[9] %}
                                <span class="badge approved">{{ row[9] }}</span>
                            {% else %}
                                <span class="badge blocked">{{ row[9] }}</span>
                            {% endif %}
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
    </div>
</div>
</body>
</html>
'''

def get_logs():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM transactions ORDER BY id DESC LIMIT 10")
    rows = cursor.fetchall()
    conn.close()
    return rows

@app.route("/", methods=["GET"])
def index():
    return render_template_string(HTML_TEMPLATE, logs=get_logs())

@app.route("/process", methods=["POST"])
def process_payment():
    cardholder = request.form["cardholder"]
    card_number = request.form["card_number"]
    amount = float(request.form["amount"])
    hour = int(request.form["hour"])
    is_foreign = int(request.form["is_foreign"])
    is_new_device = int(request.form["is_new_device"])

    # Step 1: Cybersecurity Layer - Mask & Tokenize Card Number
    masked_card, card_token = tokenize_card(card_number)

    # Step 2: AI Engine Layer - Evaluate Fraud Risk
    risk_score = evaluate_transaction_risk(amount, hour, is_foreign, is_new_device)

    timestamp = datetime.now().strftime("%H:%M:%S")
    location_label = "Foreign IP" if is_foreign else "Home IP"
    device_label = "New Device" if is_new_device else "Trusted"

    # Step 3: Automated Defense Decision
    if risk_score >= 85:
        status = "BLOCKED (HIGH RISK)"
        msg = f"🚨 TRANSACTION BLOCKED! Critical Fraud Risk ({risk_score}%). Card token {card_token} protected."
        alert_class = "alert-block"
        otp_challenge = None
    elif risk_score >= 50:
        status = "PENDING 2FA"
        otp_code = str(secrets.randbelow(900000) + 100000)
        tx_id = secrets.token_hex(4)
        pending_otps[tx_id] = {
            "code": otp_code,
            "data": (timestamp, cardholder, masked_card, card_token, amount, location_label, device_label, risk_score)
        }
        msg = f"⚠️ MEDIUM RISK ({risk_score}%): Unusual behavior detected. Please complete 2FA verification below."
        alert_class = "alert-warn"
        return render_template_string(
            HTML_TEMPLATE, logs=get_logs(), message=msg, alert_class=alert_class,
            otp_challenge={"tx_id": tx_id, "code": otp_code, "risk": risk_score}
        )
    else:
        status = "APPROVED"
        msg = f"✅ PAYMENT APPROVED! Low Risk ({risk_score}%). Processed securely using Token {card_token}."
        alert_class = "alert-safe"
        otp_challenge = None

    # Save to Audit Database
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO transactions (timestamp, cardholder, masked_card, card_token, amount, location, device_status, risk_score, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (timestamp, cardholder, masked_card, card_token, amount, location_label, device_label, risk_score, status))
    conn.commit()
    conn.close()

    return render_template_string(HTML_TEMPLATE, logs=get_logs(), message=msg, alert_class=alert_class)

@app.route("/verify_otp", methods=["POST"])
def verify_otp():
    tx_id = request.form["tx_id"]
    user_otp = request.form["user_otp"].strip()

    challenge = pending_otps.pop(tx_id, None)
    if not challenge:
        return redirect(url_for("index"))

    timestamp, cardholder, masked_card, card_token, amount, location_label, device_label, risk_score = challenge["data"]

    if user_otp == challenge["code"]:
        status = "APPROVED (2FA)"
        msg = f"✅ 2FA VERIFIED! Transaction approved for {masked_card}."
        alert_class = "alert-safe"
    else:
        status = "BLOCKED (2FA FAIL)"
        msg = f"🚨 INVALID OTP! Transaction blocked to prevent unauthorized card usage."
        alert_class = "alert-block"

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO transactions (timestamp, cardholder, masked_card, card_token, amount, location, device_status, risk_score, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (timestamp, cardholder, masked_card, card_token, amount, location_label, device_label, risk_score, status))
    conn.commit()
    conn.close()

    return render_template_string(HTML_TEMPLATE, logs=get_logs(), message=msg, alert_class=alert_class)

if __name__ == "__main__":
    init_db()
    print("🚀 Server running at: http://127.0.0.1:5000")
    app.run(debug=True)