from iaxspam.analyzer import analyze
from iaxspam.features import analyze_url, extract_urls, normalize


def test_normalize_strips_accents():
    assert normalize("PRÊMIO Promoção") == "premio promocao"


def test_url_flags():
    assert any("IP" in f for f in analyze_url("http://192.168.0.1/login").flags)
    assert any("Encurtador" in f for f in analyze_url("https://bit.ly/x").flags)
    assert any("Imita" in f for f in analyze_url("https://nubank-seguro.top/a").flags)
    assert not any("Imita" in f for f in analyze_url("https://www.nubank.com.br/").flags)


def test_extract_urls():
    assert extract_urls("veja http://a.com/x, e www.b.org.") == ["http://a.com/x", "www.b.org"]


def test_phishing_detected():
    a = analyze("ASSUNTO: Conta suspensa | CORPO: Sua conta será bloqueada em 24h. "
                "Confirme sua senha em http://nubank-verifica.top/login")
    assert a.label == "Phishing" and a.risk >= 60


def test_legit_low_risk():
    a = analyze("Bom dia, segue em anexo a ata da reunião e o relatório do projeto. Atenciosamente.")
    assert a.label == "Legitimo" and a.risk < 30
