<div align="center">

# 🛡️ iAxSpam 2.0

**Detector inteligente de phishing e spam em português** — ensemble de Machine Learning + análise de URLs + heurísticas de engenharia social, com interface web moderna.

<p>
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/scikit--learn-Ensemble_ML-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white" alt="scikit-learn"/>
  <img src="https://img.shields.io/badge/Gradio-5+-FF7C00?style=for-the-badge&logo=gradio&logoColor=white" alt="Gradio"/>
  <img src="https://img.shields.io/badge/pytest-Testes-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white" alt="pytest"/>
  <img src="https://img.shields.io/badge/Vibe_Coded-Google_Antigravity_%7C_Gemini-8E75FF?style=for-the-badge&logo=googlegemini&logoColor=white" alt="Vibe Coded com Google Antigravity e Gemini"/>
</p>

</div>

---

## 🤖 Desenvolvimento Assistido por IA (Vibe Coding)

Este projeto foi construído utilizando **Vibe Coding / AI-Assisted Engineering** no modelo **Human-in-the-Loop**, combinando direção técnica humana com geração e refatoração acelerada por agentes de IA:

- **Ferramenta / IA utilizada:** **Google Antigravity** (com modelos **Gemini**).
- **Papel humano (direção & engenharia):** definição do problema e evolução a partir da [v1](https://github.com/IlkerSobrinho/iAxSpam), desenho dos critérios de engenharia social e phishing em PT-BR, exigência de avaliação sem *data leakage* (validação cruzada 5-fold), revisão técnica do código e validação funcional com `pytest`.
- **Papel da IA:** aceleração na estruturação modular (`iaxspam/`), implementação do ensemble + extratores de features de URL, interface moderna em Gradio e escrita da suíte de testes automatizados.

> Transparência e domínio de fluxos de **Engenharia Assistida por IA** fazem parte do meu processo real de desenvolvimento voltado para o mercado atual de tecnologia e cibersegurança.

---

## 🛠️ Linguagens & Stack Tecnológica

| Camada | Tecnologias |
|---|---|
| **Linguagem principal** | **Python 3.10+** |
| **Machine Learning & NLP** | `scikit-learn` (Ensemble: Regressão Logística + Random Forest, TF-IDF de palavras e caracteres), `pandas`, `numpy`, `scipy` |
| **Persistência do Modelo** | `joblib` (`models/`) |
| **Interface Web (UI)** | `Gradio >= 5` (tema dark/glass, gauge de risco 0–100 e indicadores por severidade) |
| **Qualidade & Testes** | `pytest` |

---

## ✨ Evolução em relação ao [iAxSpam](https://github.com/IlkerSobrinho/iAxSpam) original

| Antes (v1) | Agora (v2) |
|---|---|
| Random Forest + TF-IDF de palavras | Ensemble (Regressão Logística + Random Forest) com TF-IDF de **palavras + caracteres** |
| 3 features heurísticas | 10 features numéricas + normalização de acentos |
| Só detectava palavras e `"http"` | **Análise de URL**: IP literal, encurtadores, TLD de risco, Punycode, `@`, imitação de marcas, ausência de HTTPS |
| Treinava a cada inicialização | Modelo persistido (`models/`) + CLI `train.py` |
| Acurácia medida no treino | **Validação cruzada 5-fold** honesta (vetorizador reajustado por fold) |
| Sem testes automatizados | Cobertura de testes com `pytest` |
| Interface padrão | UI dark/glass com gauge de risco 0–100 e indicadores explicáveis por severidade |

## 📊 Desempenho (CV 5-fold, 354 amostras)

Acurácia **88,4%** · F1 macro **0,884**. Métricas completas em `models/metrics.json`.
> O dataset ainda é pequeno; o maior ganho futuro está em ampliá-lo (veja o Roadmap).

## 🚀 Como rodar

```bash
pip install -r requirements.txt
python train.py     # treina e gera models/ (opcional, treina automaticamente se faltar)
python app.py       # abre a interface em http://127.0.0.1:7860
pytest              # executa a suíte de testes
```

## 🧱 Estrutura do Projeto

```text
iaxspam/
  features.py   # análise de URLs, palavras de pressão/spam, features numéricas
  model.py      # vetorização TF-IDF, ensemble, validação cruzada, persistência
  analyzer.py   # veredito + score de risco 0-100 + indicadores explicáveis
app.py          # interface web Gradio
train.py        # CLI de treinamento
data/           # dataset_cyber.csv
tests/          # testes automatizados (pytest)
```

## 🗺️ Roadmap
- [ ] Ampliar dataset (>2.000 amostras) e adicionar split de teste fixo
- [ ] Análise de cabeçalhos de e-mail (SPF/DKIM/Reply-To) a partir de arquivo `.eml`
- [ ] Consulta opcional a bases de reputação (ex.: URLhaus)
- [ ] API REST (FastAPI) + Dockerfile
- [ ] Extensão de navegador / bot de Telegram

## 👤 Autor
**Ilker Sobrinho** — projeto originado na avaliação A3 de Ciência da Computação (IBMR) e evoluído com foco em Cibersegurança e Engenharia Assistida por IA.
