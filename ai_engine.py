import numpy as np
from sklearn.ensemble import IsolationForest
import joblib
import os

MODEL_PATH = "fraud_model.pkl"

def train_ai_model():
    """Trains the Isolation Forest model on normal transaction behavior."""
    np.random.seed(42)
    
    # Generate 1,000 normal transactions:
    # Amount: $5 to $350, Hour: 8 AM to 10 PM, Same Country: 0, Trusted Device: 0
    normal_amounts = np.random.normal(loc=80, scale=45, size=1000).clip(5, 350)
    normal_hours = np.random.randint(8, 23, size=1000)
    same_country = np.zeros(1000)    # 0 = Home country
    trusted_device = np.zeros(1000)  # 0 = Known/Trusted device

    X_train = np.column_stack((normal_amounts, normal_hours, same_country, trusted_device))

    # Initialize and train Isolation Forest for Anomaly Detection
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit(X_train)
    
    joblib.dump(model, MODEL_PATH)
    print("[SUCCESS] AI Fraud Detection Model trained and saved to fraud_model.pkl")

def evaluate_transaction_risk(amount, hour, is_foreign_country, is_new_device):
    """Evaluates a transaction and returns a Risk Score between 0 and 100."""
    if not os.path.exists(MODEL_PATH):
        train_ai_model()

    model = joblib.load(MODEL_PATH)
    features = np.array([[amount, hour, is_foreign_country, is_new_device]])

    # decision_function returns negative values for anomalies and positive for normal
    raw_score = model.decision_function(features)[0]
    
    # Normalize raw score into a percentage (0% = Safe, 100% = High Fraud Risk)
    risk_score = int(np.clip((0.25 - raw_score) * 160, 5, 99))

    # Hybrid Security Rules + AI Score reinforcement
    if is_foreign_country == 1 and amount > 500:
        risk_score = max(risk_score, 85)
    if is_new_device == 1 and is_foreign_country == 1:
        risk_score = max(risk_score, 92)

    return risk_score

if __name__ == "__main__":
    train_ai_model()
    print("Normal Test ($50, 14:00, Local, Trusted):", evaluate_transaction_risk(50, 14, 0, 0), "%")
    print("Fraud Test ($2500, 03:00, Foreign, New Device):", evaluate_transaction_risk(2500, 3, 1, 1), "%")
    