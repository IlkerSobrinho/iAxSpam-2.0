"""Extração de sinais (features) de segurança de mensagens: texto, URLs e cabeçalho."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlparse

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+", re.I)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
              "rebrand.ly", "shorturl.at", "tiny.cc", "buff.ly", "rb.gy"}
RISKY_TLDS = {"xyz", "top", "click", "link", "gq", "tk", "ml", "cf", "ga", "work",
              "support", "online", "site", "icu", "buzz", "rest", "cam", "zip", "mov"}
BRANDS = ["nubank", "itau", "bradesco", "santander", "caixa", "bancodobrasil", "inter",
          "mercadolivre", "mercadopago", "paypal", "netflix", "spotify", "amazon", "apple",
          "microsoft", "google", "correios", "receita", "gov", "serasa", "picpay", "pix"]
OFFICIAL = {"nubank.com.br", "itau.com.br", "bradesco.com.br", "santander.com.br",
            "caixa.gov.br", "bb.com.br", "mercadolivre.com.br", "mercadopago.com.br",
            "paypal.com", "netflix.com", "spotify.com", "amazon.com", "amazon.com.br",
            "apple.com", "microsoft.com", "google.com", "correios.com.br",
            "gov.br", "serasa.com.br", "picpay.com"}

PRESSURE = ["bloqueio", "bloquead", "suspens", "suspensa", "verificar", "confirme", "atualize",
            "senha", "perder", "urgente", "imediatamente", "clique aqui", "24h", "48h",
            "irregular", "inconsistencia", "retido", "cancelad", "expira", "ultimo aviso",
            "acesso suspeito", "login", "token", "codigo de seguranca", "cpf"]
SPAM = ["ganhou", "premio", "desconto", "oferta", "promocao", "pix", "sorteio", "gratis",
        "imperdivel", "cupom", "compre", "black friday", "so hoje", "ultimas unidades",
        "cashback", "ganhe", "renda extra", "descadastrar", "cancelar recebimento"]
LEGIT = ["reuniao", "ata", "relatorio", "anexo", "obrigado", "atenciosamente", "pedido",
         "nota fiscal", "agenda", "segue", "bom dia", "boa tarde", "prazo", "projeto"]


def normalize(text: str) -> str:
    """minúsculas + remove acentos (robusto a variações de escrita)."""
    t = unicodedata.normalize("NFKD", str(text).lower())
    return "".join(c for c in t if not unicodedata.combining(c))


@dataclass
class UrlReport:
    url: str
    host: str
    flags: list[str]

    @property
    def risk(self) -> int:
        return len(self.flags)


def registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "gov", "org", "net"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyze_url(url: str) -> UrlReport:
    raw = url if re.match(r"https?://", url, re.I) else "http://" + url
    p = urlparse(raw)
    host = (p.hostname or "").lower()
    flags: list[str] = []
    if not host:
        return UrlReport(url, host, ["URL malformada"])
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        flags.append("Usa endereço IP em vez de domínio")
    if host in SHORTENERS:
        flags.append("Encurtador de URL (destino oculto)")
    if raw.lower().startswith("http://"):
        flags.append("Sem HTTPS")
    if "@" in (p.netloc or ""):
        flags.append("Contém '@' (disfarce de destino)")
    if host.startswith("xn--") or ".xn--" in host:
        flags.append("Domínio Punycode (possível homógrafo)")
    tld = host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        flags.append(f"TLD de alto risco (.{tld})")
    if host.count(".") >= 4:
        flags.append("Excesso de subdomínios")
    if host.count("-") >= 2:
        flags.append("Muitos hífens no domínio")
    reg = registrable(host)
    squashed = host.replace("-", "").replace(".", "")
    if reg not in OFFICIAL:
        for b in BRANDS:
            if b in squashed:
                flags.append(f"Imita marca '{b}' em domínio não oficial")
                break
    return UrlReport(url, host, flags)


def extract_urls(text: str) -> list[str]:
    return [u.rstrip(".,;:!?") for u in URL_RE.findall(text)]


def count_hits(norm_text: str, terms: list[str]) -> list[str]:
    return [t for t in terms if t in norm_text]


FEATURE_NAMES = ["n_urls", "url_risk", "pressure", "spam", "legit", "caps_ratio",
                 "exclaim", "digits_ratio", "length_log", "has_subject"]


def numeric_features(text: str) -> list[float]:
    import math

    norm = normalize(text)
    urls = [analyze_url(u) for u in extract_urls(text)]
    letters = [c for c in text if c.isalpha()]
    caps = sum(c.isupper() for c in letters) / max(len(letters), 1)
    digits = sum(c.isdigit() for c in text) / max(len(text), 1)
    return [
        float(len(urls)),
        float(sum(u.risk for u in urls)),
        float(len(count_hits(norm, PRESSURE))),
        float(len(count_hits(norm, SPAM))),
        float(len(count_hits(norm, LEGIT))),
        caps,
        float(text.count("!")),
        digits,
        math.log1p(len(text)),
        1.0 if "assunto:" in norm else 0.0,
    ]
