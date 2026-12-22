import os

import joblib
import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, '..', 'models')
DEMO_PATH = os.path.join(BASE_DIR, '..', 'data', 'demo_sample_traffic.csv')
RAW_PATH = os.path.join(BASE_DIR, '..', 'data', 'raw', 'cicids2017_cleaned.csv')

print("Loading saved model and preprocessing tools...")
model = joblib.load(os.path.join(MODEL_DIR, 'random_forest_model.pkl'))
scaler = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
label_encoder = joblib.load(os.path.join(MODEL_DIR, 'label_encoder.pkl'))
feature_names = joblib.load(os.path.join(MODEL_DIR, 'feature_names.pkl'))

data_path = DEMO_PATH if os.path.exists(DEMO_PATH) else RAW_PATH
print(f"Reading held-out attack samples from {data_path}...")
df = pd.read_csv(data_path)
df.columns = df.columns.str.strip()

attack_samples = df.groupby('Attack Type', as_index=False).first()
X_clean = attack_samples[feature_names].replace([np.inf, -np.inf], np.nan).fillna(0.0)
scaled = scaler.transform(X_clean)
probs = model.predict_proba(scaled)

print("\n" + "=" * 78)
print(f"{'ACTUAL ATTACK TYPE':<20} | {'AI PREDICTION':<20} | {'CONFIDENCE':>10} | STATUS")
print("=" * 78)

matches = 0
for idx, row in attack_samples.iterrows():
    ground_truth = row['Attack Type']
    pred_idx = int(np.argmax(probs[idx]))
    predicted_label = label_encoder.inverse_transform([pred_idx])[0]
    confidence = float(probs[idx][pred_idx]) * 100.0
    is_match = ground_truth == predicted_label
    if is_match:
        matches += 1
    status = "PASS (MATCH)" if is_match else "MISMATCH"
    print(f"{ground_truth:<20} | {predicted_label:<20} | {confidence:>9.1f}% | {status}")

print("=" * 78)
print(f"Matched {matches}/{len(attack_samples)} attack categories.")
