"""Análise híbrida: modelo de ML + regras de segurança -> veredito, risco e explicação."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

from .features import (PRESSURE, SPAM, UrlReport, analyze_url, count_hits, extract_urls,
                       normalize)
from .model import LABELS, load_model


@dataclass
class Analysis:
    label: str
    confidence: float
    probs: dict[str, float]
    risk: int                       # 0-100
    level: str                      # Baixo / Médio / Alto / Crítico
    indicators: list[tuple[str, str]] = field(default_factory=list)  # (severidade, texto)
    urls: list[UrlReport] = field(default_factory=list)


@lru_cache(maxsize=1)
def _bundle():
    return load_model()


def _level(risk: int) -> str:
    return "Baixo" if risk < 25 else "Médio" if risk < 50 else "Alto" if risk < 75 else "Crítico"


def analyze(text: str) -> Analysis:
    b = _bundle()
    X = b["vectorizer"].transform([text])
    proba = b["model"].predict_proba(X)[0]
    probs = {c: float(p) for c, p in zip(b["model"].classes_, proba)}
    label = max(probs, key=probs.get)

    norm = normalize(text)
    urls = [analyze_url(u) for u in extract_urls(text)]
    pressure = count_hits(norm, PRESSURE)
    spam = count_hits(norm, SPAM)
    ind: list[tuple[str, str]] = []

    url_pts = 0
    for u in urls:
        for f in u.flags:
            ind.append(("high" if u.risk >= 2 else "med", f"{u.host or u.url}: {f}"))
        url_pts += min(u.risk, 3) * 8
    if pressure:
        ind.append(("high", "Pressão/urgência (engenharia social): " + ", ".join(pressure[:6])))
    if spam:
        ind.append(("med", "Gatilhos promocionais: " + ", ".join(spam[:6])))
    letters = [c for c in text if c.isalpha()]
    if letters and sum(c.isupper() for c in letters) / len(letters) > 0.45 and len(letters) > 25:
        ind.append(("low", "Excesso de letras maiúsculas"))
    if text.count("!") >= 3:
        ind.append(("low", "Excesso de exclamações"))
    if not ind:
        ind.append(("ok", "Nenhum indicador de risco relevante encontrado"))

    # Risco: probabilidade de ameaça (modelo) combinada com evidências determinísticas.
    threat = probs.get("Phishing", 0) + 0.55 * probs.get("Spam", 0)
    risk = threat * 80 + min(url_pts, 25) + min(len(pressure) * 3, 12)
    if label == "Legitimo" and not urls:
        risk *= 0.6
    risk = int(max(0, min(100, round(risk))))
    return Analysis(label, probs[label], probs, risk, _level(risk), ind, urls)
