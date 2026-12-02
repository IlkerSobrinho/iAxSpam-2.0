"""Treino, avaliação e persistência do classificador (TF-IDF palavra+char + features + ensemble)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.preprocessing import MaxAbsScaler

from .features import normalize, numeric_features

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "dataset_cyber.csv"
MODEL_PATH = ROOT / "models" / "iaxspam.joblib"
MODEL_HASH_PATH = ROOT / "models" / "iaxspam.sha256"
METRICS_PATH = ROOT / "models" / "metrics.json"
LABELS = ["Legitimo", "Phishing", "Spam"]


class Vectorizer:
    """Combina TF-IDF de palavras, de caracteres e features numéricas de segurança."""

    def __init__(self):
        self.word = TfidfVectorizer(ngram_range=(1, 2), max_features=4000, sublinear_tf=True)
        self.char = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=6000,
                                    sublinear_tf=True)
        self.scaler = MaxAbsScaler()

    def _num(self, texts):
        return np.array([numeric_features(t) for t in texts])

    def fit_transform(self, texts):
        n = [normalize(t) for t in texts]
        return hstack([self.word.fit_transform(n), self.char.fit_transform(n),
                       csr_matrix(self.scaler.fit_transform(self._num(texts)))]).tocsr()

    def transform(self, texts):
        n = [normalize(t) for t in texts]
        return hstack([self.word.transform(n), self.char.transform(n),
                       csr_matrix(self.scaler.transform(self._num(texts)))]).tocsr()


def make_classifier():
    return VotingClassifier(
        [("lr", LogisticRegression(max_iter=2000, C=8, class_weight="balanced")),
         ("rf", RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42,
                                       n_jobs=-1))],
        voting="soft", weights=[2, 1])


def load_data(path: Path = DATA) -> pd.DataFrame:
    df = pd.read_csv(path).dropna().drop_duplicates(subset="text")
    return df[df["label"].isin(LABELS)].reset_index(drop=True)


def train(path: Path = DATA) -> dict:
    df = load_data(path)
    X_txt, y = df["text"].tolist(), df["label"].values
    # Validação cruzada honesta: vetorizador é reajustado em cada fold.
    preds = np.empty(len(y), dtype=object)
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=42).split(X_txt, y):
        v = Vectorizer()
        Xtr = v.fit_transform([X_txt[i] for i in tr])
        clf = make_classifier().fit(Xtr, y[tr])
        preds[te] = clf.predict(v.transform([X_txt[i] for i in te]))
    rep = classification_report(y, preds, labels=LABELS, output_dict=True, zero_division=0)
    metrics = {
        "samples": int(len(df)),
        "class_counts": df["label"].value_counts().to_dict(),
        "cv_accuracy": round(float((preds == y).mean()), 4),
        "cv_macro_f1": round(float(rep["macro avg"]["f1-score"]), 4),
        "per_class": {k: {m: round(rep[k][m], 3) for m in ("precision", "recall", "f1-score")}
                      for k in LABELS},
        "confusion_matrix": {"labels": LABELS,
                             "matrix": confusion_matrix(y, preds, labels=LABELS).tolist()},
    }
    v = Vectorizer()
    clf = make_classifier().fit(v.fit_transform(X_txt), y)
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump({"vectorizer": v, "model": clf}, MODEL_PATH)
    MODEL_HASH_PATH.write_text(_file_sha256(MODEL_PATH), encoding="utf-8")
    METRICS_PATH.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    return metrics


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_model():
    if not MODEL_PATH.exists():
        train()
    if MODEL_HASH_PATH.exists():
        expected = MODEL_HASH_PATH.read_text(encoding="utf-8").strip()
        actual = _file_sha256(MODEL_PATH)
        if actual != expected:
            raise ValueError("Falha de integridade SHA-256 no arquivo de modelo. Reexecute 'python train.py'.")
    return joblib.load(MODEL_PATH)
