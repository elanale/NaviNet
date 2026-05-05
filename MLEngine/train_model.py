#!/usr/bin/env python3
"""
Train a port scan detection model from labeled flow data.
Usage: python3 train_model.py --input training_data.xlsx --output ~/NaviNet/files/
"""
import json
import sys
import pickle
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from pathlib import Path

def train(input_file: str, output_dir: str) -> None:
    print(f"[*] Loading {input_file}...", file=sys.stderr)
    df = pd.read_csv(input_file) if input_file.endswith('.csv') else pd.read_excel(input_file)
    
    print(f"[*] {len(df)} flows loaded.", file=sys.stderr)
    
    # Select features (drop label, handle NaN)
    feature_cols = [col for col in df.columns if col.lower() != 'label']
    X = df[feature_cols].fillna(0).astype(np.float32)
    y = (df['label'].str.lower() == 'malicious').astype(int)  # 1=malicious, 0=benign
    
    print(f"[*] Features: {list(X.columns)}", file=sys.stderr)
    print(f"[*] Training on {len(X)} flows ({y.sum()} malicious, {(y==0).sum()} benign)...", file=sys.stderr)
    
    # Train RandomForest
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        random_state=42,
        n_jobs=-1,
        class_weight='balanced'  # Handle class imbalance
    )
    model.fit(X, y)
    
    # Evaluate
    train_acc = model.score(X, y)
    print(f"[*] Train accuracy: {train_acc:.2%}", file=sys.stderr)
    
    # Feature importance
    feature_importance = dict(zip(X.columns, model.feature_importances_))
    top_features = sorted(feature_importance.items(), key=lambda x: x[1], reverse=True)[:5]
    print(f"[*] Top features: {top_features}", file=sys.stderr)
    
    # Save model
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "model.pkl"
    meta_path = output_dir / "model_meta.json"
    
    with open(model_path, 'wb') as f:
        pickle.dump(model, f)
    print(f"[+] Model saved to {model_path}", file=sys.stderr)
    
    # Save metadata
    meta = {
        "feature_cols": list(X.columns),
        "accuracy": float(train_acc),
        "malicious_count": int(y.sum()),
        "benign_count": int((y == 0).sum()),
        "feature_importance": dict(top_features),
    }
    with open(meta_path, 'w') as f:
        json.dump(meta, f, indent=2)
    print(f"[+] Metadata saved to {meta_path}", file=sys.stderr)
    
    # Output success JSON for Tauri
    print(json.dumps({
        "status": "success",
        "model_path": str(model_path),
        "accuracy": float(train_acc),
        "samples": len(X),
        "malicious": int(y.sum()),
        "benign": int((y == 0).sum())
    }))

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="Input xlsx/csv file")
    parser.add_argument("--output", required=True, help="Output directory for model.pkl")
    args = parser.parse_args()
    
    try:
        train(args.input, args.output)
    except Exception as e:
        print(json.dumps({"status": "error", "message": str(e)}))
        sys.exit(1)