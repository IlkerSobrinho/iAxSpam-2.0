<div align="center">

# 🛡️ iAxSpam 2.0

**Detector inteligente de phishing e spam em português** — ensemble de ML + análise de URLs + heurísticas de engenharia social, com interface web moderna.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-ensemble-F7931E?logo=scikitlearn&logoColor=white)
![Gradio](https://img.shields.io/badge/UI-Gradio-6366f1)
![Tests](https://img.shields.io/badge/tests-pytest-22c55e)

</div>

## ✨ Evolução em relação ao [iAxSpam](https://github.com/IlkerSobrinho/iAxSpam) original

| Antes (v1) | Agora (v2) |
|---|---|
| Random Forest + TF-IDF de palavras | Ensemble (Regressão Logística + Random Forest) com TF-IDF de **palavras + caracteres** |
| 3 features heurísticas | 10 features numéricas + normalização de acentos |
| Só detectava palavras e "http" | **Análise de URL**: IP, encurtadores, TLD de risco, Punycode, `@`, imitação de marcas, sem HTTPS |
| Treinava a cada inicialização | Modelo persistido (`models/`) + `train.py` |
| Acurácia medida no treino | **Validação cruzada 5-fold** honesta (vetorizador reajustado por fold) |
| Sem testes | `pytest` |
| Interface padrão | UI dark/glass com gauge de risco 0–100 e indicadores por severidade |

## 📊 Desempenho (CV 5-fold, 354 amostras)

Acurácia **88,4%** · F1 macro **0,884**. Métricas completas em `models/metrics.json`.
> O dataset ainda é pequeno; o maior ganho futuro está em ampliá-lo (veja o Roadmap).

## 🚀 Como rodar

```bash
pip install -r requirements.txt
python train.py     # treina e gera models/ (opcional, treina sozinho se faltar)
python app.py       # abre a interface em http://127.0.0.1:7860
pytest              # testes
```

## 🧱 Estrutura

```
iaxspam/
  features.py   # URLs, palavras de pressão/spam, features numéricas
  model.py      # vetorização, ensemble, validação cruzada, persistência
  analyzer.py   # veredito + risco 0-100 + indicadores explicáveis
app.py          # interface Gradio
train.py        # CLI de treino
data/           # dataset_cyber.csv
tests/          # pytest
```

## 🗺️ Roadmap
- [ ] Ampliar dataset (>2.000 amostras) e adicionar split de teste fixo
- [ ] Análise de cabeçalhos de e-mail (SPF/DKIM/Reply-To) a partir de arquivo `.eml`
- [ ] Consulta opcional a bases de reputação (ex.: URLhaus)
- [ ] API REST (FastAPI) + Dockerfile
- [ ] Extensão de navegador / bot de Telegram

## 👤 Autor
**Ilker Sobrinho (Nizakix)** — projeto originado na avaliação A3 de Ciência da Computação (IBMR).

