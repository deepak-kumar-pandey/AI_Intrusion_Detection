import json
import os

import joblib
import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(page_title="AI Network Intrusion Detection System", layout="wide")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, '..', 'models')
DEMO_DATA_PATH = os.path.join(BASE_DIR, '..', 'data', 'demo_sample_traffic.csv')
RAW_DATA_PATH = os.path.join(BASE_DIR, '..', 'data', 'raw', 'cicids2017_cleaned.csv')
METRICS_PATH = os.path.join(MODEL_DIR, 'metrics.json')


@st.cache_resource
def load_artifacts():
    model = joblib.load(os.path.join(MODEL_DIR, 'random_forest_model.pkl'))
    scaler = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
    label_encoder = joblib.load(os.path.join(MODEL_DIR, 'label_encoder.pkl'))
    feature_names = joblib.load(os.path.join(MODEL_DIR, 'feature_names.pkl'))
    metrics = None
    if os.path.exists(METRICS_PATH):
        with open(METRICS_PATH, 'r', encoding='utf-8') as f:
            metrics = json.load(f)
    return model, scaler, label_encoder, feature_names, metrics


def clean_features(df: pd.DataFrame, feature_names: list[str]) -> tuple[pd.DataFrame, int]:
    """Coerce to numeric, replace inf/-inf/NaN with 0.0, and return count of imputed cells."""
    subset = df[feature_names].apply(pd.to_numeric, errors='coerce')
    subset = subset.replace([np.inf, -np.inf], np.nan)
    imputed_count = int(subset.isna().sum().sum())
    return subset.fillna(0.0), imputed_count


def predict_with_confidence(df_clean: pd.DataFrame, model, scaler, label_encoder):
    scaled = scaler.transform(df_clean)
    probs = model.predict_proba(scaled)
    pred_indices = np.argmax(probs, axis=1)
    labels = label_encoder.inverse_transform(pred_indices)
    confidences = np.round(np.max(probs, axis=1) * 100.0, 2)
    return labels, confidences


@st.cache_data(show_spinner=False)
def load_signature_samples(data_path: str) -> pd.DataFrame:
    df = pd.read_csv(data_path)
    df.columns = df.columns.str.strip()
    return df.groupby('Attack Type', as_index=False).first()


with st.spinner("Loading AI model artifacts..."):
    model, scaler, label_encoder, feature_names, metrics = load_artifacts()

st.title("AI-Based Network Intrusion Detection System")
st.markdown("Real-time and batch network traffic classification powered by Random Forest.")

menu = st.sidebar.radio(
    "Navigation", ["Attack Signature Tester", "Batch Traffic Analysis", "Model Details"]
)

if menu == "Attack Signature Tester":
    st.header("Test Held-Out Attack Signatures")
    use_demo = os.path.exists(DEMO_DATA_PATH)
    source_path = DEMO_DATA_PATH if use_demo else RAW_DATA_PATH
    source_label = "held-out demo dataset" if use_demo else "full CICIDS2017 dataset"
    st.write(
        f"Extract one representative sample per attack category from the **{source_label}** "
        "and evaluate model classification with confidence scores."
    )

    if st.button("Sample & Evaluate Attacks", type="primary"):
        if not os.path.exists(source_path):
            st.error(f"Dataset not found at `{source_path}`. Run `python src/train_model.py` first.")
        else:
            with st.spinner("Evaluating attack signatures..."):
                samples = load_signature_samples(source_path)
                X_clean, imputed = clean_features(samples, feature_names)
                preds, confs = predict_with_confidence(X_clean, model, scaler, label_encoder)

                res_df = pd.DataFrame({
                    "Actual Attack Type": samples["Attack Type"],
                    "AI Prediction": preds,
                    "Confidence (%)": confs,
                    "Status": [
                        "MATCH" if a == p else "MISMATCH"
                        for a, p in zip(samples["Attack Type"], preds)
                    ],
                })

            if imputed > 0:
                st.info(f"Cleaned {imputed} invalid (NaN/inf) feature value(s) before inference.")

            matched = int((res_df["Status"] == "MATCH").sum())
            total = len(res_df)
            st.metric("Signature Match Rate", f"{matched} / {total}")
            st.dataframe(res_df, use_container_width=True)

            fig = px.bar(
                res_df,
                x="Actual Attack Type",
                y="Confidence (%)",
                color="Status",
                color_discrete_map={"MATCH": "#28a745", "MISMATCH": "#dc3545"},
                title="Prediction Confidence & Match Status per Category",
                range_y=[0, 105],
            )
            st.plotly_chart(fig, use_container_width=True)

elif menu == "Batch Traffic Analysis":
    st.header("Analyze Batch Traffic Log")
    uploaded_file = st.file_uploader("Upload a CSV file containing 52 flow metrics", type=["csv"])

    if uploaded_file is not None:
        batch_df = pd.read_csv(uploaded_file)
        batch_df.columns = batch_df.columns.str.strip()

        missing = [col for col in feature_names if col not in batch_df.columns]
        if missing:
            st.error(
                f"Missing {len(missing)} required feature column(s): {missing[:5]}"
                + ("..." if len(missing) > 5 else "")
            )
        else:
            with st.spinner("Cleaning features and analyzing flows..."):
                X_clean, imputed = clean_features(batch_df, feature_names)
                labels, confs = predict_with_confidence(X_clean, model, scaler, label_encoder)

                # Place Prediction and Confidence (%) as the first two columns
                remaining_cols = [
                    c for c in batch_df.columns if c not in ("Prediction", "Confidence (%)")
                ]
                result_df = batch_df[remaining_cols].copy()
                result_df.insert(0, "Confidence (%)", confs)
                result_df.insert(0, "Prediction", labels)

            st.success(f"Analysis complete on {len(result_df):,} flow records.")
            if imputed > 0:
                st.warning(
                    f"Replaced {imputed:,} invalid (NaN/inf/non-numeric) value(s) with 0.0 before scaling."
                )

            normal_count = int((result_df["Prediction"] == "Normal Traffic").sum())
            attack_count = len(result_df) - normal_count
            avg_conf = float(result_df["Confidence (%)"].mean())

            col1, col2, col3 = st.columns(3)
            col1.metric("Normal Traffic Flows", f"{normal_count:,}")
            col2.metric("Detected Threats", f"{attack_count:,}", delta_color="inverse")
            col3.metric("Mean Confidence", f"{avg_conf:.1f}%")

            dist = result_df["Prediction"].value_counts().reset_index()
            dist.columns = ["Traffic Type", "Count"]
            fig = px.pie(
                dist,
                names="Traffic Type",
                values="Count",
                title="Detected Traffic Distribution",
                hole=0.4,
            )
            st.plotly_chart(fig, use_container_width=True)

            st.subheader("Classified Flow Records")
            detected_classes = sorted(result_df["Prediction"].unique().tolist())
            selected_class = st.selectbox(
                "Filter by Prediction Class",
                options=["All"] + detected_classes,
                index=0,
            )

            if selected_class == "All":
                filtered_df = result_df
                download_label = "Download All Predictions CSV"
                download_name = "nids_predictions.csv"
            else:
                filtered_df = result_df[result_df["Prediction"] == selected_class]
                safe_name = selected_class.lower().replace(" ", "_")
                download_label = f"Download '{selected_class}' Rows CSV"
                download_name = f"nids_predictions_{safe_name}.csv"

            st.caption(f"Showing {len(filtered_df):,} of {len(result_df):,} rows.")

            csv_bytes = filtered_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                label=download_label,
                data=csv_bytes,
                file_name=download_name,
                mime="text/csv",
            )

            st.dataframe(filtered_df, use_container_width=True, height=500)

elif menu == "Model Details":
    st.header("Model Architecture & Evaluation Metrics")
    if metrics:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Held-Out Accuracy", f"{metrics['accuracy'] * 100:.2f}%")
        c2.metric("Macro F1", f"{metrics['macro_f1']:.4f}")
        c3.metric("Weighted F1", f"{metrics['weighted_f1']:.4f}")
        c4.metric("Features", str(metrics['feature_count']))

        st.markdown(
            f"""
            - **Algorithm:** `{metrics['algorithm']}`
            - **Scaler:** `{metrics['scaler']}`
            - **Dataset Split:** {metrics['train_rows']:,} train / {metrics['test_rows']:,} held-out test rows
            - **Detection Scope:** {', '.join(metrics['classes'])}
            """
        )

        report_rows = []
        for cls_name in metrics['classes']:
            cls_stats = metrics['classification_report'].get(cls_name, {})
            report_rows.append({
                "Class": cls_name,
                "Precision": round(cls_stats.get("precision", 0.0), 4),
                "Recall": round(cls_stats.get("recall", 0.0), 4),
                "F1-Score": round(cls_stats.get("f1-score", 0.0), 4),
                "Support": int(cls_stats.get("support", 0)),
            })
        st.subheader("Per-Class Held-Out Performance")
        st.dataframe(pd.DataFrame(report_rows), use_container_width=True)
    else:
        st.markdown(
            f"""
            - **Algorithm:** `RandomForestClassifier` ({model.n_estimators} estimators)
            - **Scaler:** `{type(scaler).__name__}`
            - **Monitored Features:** {len(feature_names)} statistical flow parameters
            - **Detection Scope:** {', '.join(label_encoder.classes_)}
            """
        )
        st.info("Run `python src/train_model.py` to generate `models/metrics.json` with detailed evaluation stats.")

    st.subheader("Registered Features")
    st.json(feature_names)
