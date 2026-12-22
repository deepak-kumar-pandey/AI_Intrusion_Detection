import json
import os
import time
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, '..', 'data', 'raw', 'cicids2017_cleaned.csv')
DEMO_PATH = os.path.join(BASE_DIR, '..', 'data', 'demo_sample_traffic.csv')
MODEL_DIR = os.path.join(BASE_DIR, '..', 'models')
METRICS_PATH = os.path.join(MODEL_DIR, 'metrics.json')


def clean_features(df: pd.DataFrame) -> pd.DataFrame:
    cleaned = df.replace([np.inf, -np.inf], np.nan)
    return cleaned.fillna(0.0)


def main():
    print(f"Loading dataset from {DATA_PATH}...")
    df = pd.read_csv(DATA_PATH)
    df.columns = df.columns.str.strip()

    if 'Attack Type' not in df.columns:
        raise ValueError("Expected 'Attack Type' target column in dataset.")

    feature_names = [c for c in df.columns if c != 'Attack Type']
    X = clean_features(df[feature_names])
    y_raw = df['Attack Type'].astype(str).str.strip()

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)

    print(f"Dataset shape: {df.shape[0]:,} rows x {len(feature_names)} features")
    print("Splitting train (80%) / test (20%) BEFORE fitting scaler (leak-free)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Fit scaler strictly on training split
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    print("Training RandomForestClassifier (n_estimators=50, class_weight='balanced_subsample')...")
    t0 = time.time()
    rf_model = RandomForestClassifier(
        n_estimators=50,
        class_weight='balanced_subsample',
        random_state=42,
        n_jobs=-1,
    )
    rf_model.fit(X_train_scaled, y_train)
    train_minutes = round((time.time() - t0) / 60, 2)
    print(f"Training completed in {train_minutes} minutes.")

    y_pred = rf_model.predict(X_test_scaled)
    accuracy = float(accuracy_score(y_test, y_pred))
    macro_f1 = float(f1_score(y_test, y_pred, average='macro'))
    weighted_f1 = float(f1_score(y_test, y_pred, average='weighted'))
    report_dict = classification_report(
        y_test, y_pred, target_names=label_encoder.classes_, output_dict=True
    )
    report_text = classification_report(
        y_test, y_pred, target_names=label_encoder.classes_
    )

    print(f"\nHeld-out Test Accuracy: {accuracy * 100:.2f}%")
    print(f"Macro F1: {macro_f1:.4f} | Weighted F1: {weighted_f1:.4f}\n")
    print(report_text)

    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(rf_model, os.path.join(MODEL_DIR, 'random_forest_model.pkl'))
    joblib.dump(scaler, os.path.join(MODEL_DIR, 'scaler.pkl'))
    joblib.dump(label_encoder, os.path.join(MODEL_DIR, 'label_encoder.pkl'))
    joblib.dump(feature_names, os.path.join(MODEL_DIR, 'feature_names.pkl'))

    metrics = {
        'trained_at_utc': datetime.now(timezone.utc).isoformat(),
        'algorithm': 'RandomForestClassifier (n_estimators=50, class_weight=balanced_subsample)',
        'scaler': 'StandardScaler (fit strictly on train split)',
        'total_rows': int(len(df)),
        'train_rows': int(len(X_train)),
        'test_rows': int(len(X_test)),
        'feature_count': len(feature_names),
        'classes': list(label_encoder.classes_),
        'train_minutes': train_minutes,
        'accuracy': accuracy,
        'macro_f1': macro_f1,
        'weighted_f1': weighted_f1,
        'classification_report': report_dict,
    }
    with open(METRICS_PATH, 'w', encoding='utf-8') as f:
        json.dump(metrics, f, indent=2)

    # Export a compact, balanced held-out demo CSV (up to 100 rows per class)
    test_export = X_test.copy()
    test_export['Attack Type'] = label_encoder.inverse_transform(y_test)
    demo_parts = [
        group.sample(n=min(len(group), 100), random_state=42)
        for _, group in test_export.groupby('Attack Type', sort=True)
    ]
    demo_df = pd.concat(demo_parts, ignore_index=True)
    demo_df.to_csv(DEMO_PATH, index=False)

    print(f"Saved model artifacts & metrics to {MODEL_DIR}")
    print(f"Saved held-out demo dataset ({len(demo_df)} rows) to {DEMO_PATH}")


if __name__ == '__main__':
    main()
