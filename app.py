"""Interface web moderna do iAxSpam (Gradio). Execute: python app.py"""
from __future__ import annotations

import html
import json

import gradio as gr

from iaxspam import __version__
from iaxspam.analyzer import analyze
from iaxspam.model import METRICS_PATH, load_model

COLORS = {"Legitimo": "#22c55e", "Spam": "#f59e0b", "Phishing": "#ef4444"}
LABEL_PT = {"Legitimo": "Legítimo", "Spam": "Spam", "Phishing": "Phishing"}
ICON = {"Legitimo": "✅", "Spam": "📢", "Phishing": "🎣"}
SEV = {"high": ("#ef4444", "ALTO"), "med": ("#f59e0b", "MÉDIO"), "low": ("#60a5fa", "BAIXO"),
       "ok": ("#22c55e", "OK")}

CSS = """
.gradio-container{max-width:1180px!important;margin:auto;
  background:radial-gradient(1200px 600px at 10% -10%,#312e81 0,transparent 55%),
             radial-gradient(900px 500px at 100% 0,#0e7490 0,transparent 50%),#070b14!important;}
.hero{padding:28px 8px 8px;text-align:center}
.hero h1{font-size:2.5rem;font-weight:800;margin:0;letter-spacing:-.03em;
  background:linear-gradient(90deg,#a5b4fc,#22d3ee,#a5b4fc);-webkit-background-clip:text;
  background-clip:text;color:transparent}
.hero p{color:#94a3b8;margin:.4rem 0 0}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.72rem;
  background:#ffffff14;border:1px solid #ffffff22;color:#cbd5e1;margin:8px 4px 0}
.glass{background:#ffffff0d;border:1px solid #ffffff1c;border-radius:18px;padding:20px;
  backdrop-filter:blur(14px);box-shadow:0 10px 40px #0006}
.verdict{display:flex;gap:22px;align-items:center}
.gauge{--p:0;--c:#22c55e;width:128px;height:128px;border-radius:50%;flex:none;display:grid;
  place-items:center;background:conic-gradient(var(--c) calc(var(--p)*1%),#ffffff14 0)}
.gauge>div{width:100px;height:100px;border-radius:50%;background:#0b1220;display:grid;
  place-items:center;text-align:center}
.gauge b{font-size:1.9rem;line-height:1;color:#fff}.gauge small{color:#94a3b8;font-size:.65rem}
.vlabel{font-size:2rem;font-weight:800;margin:0}.vsub{color:#94a3b8;margin:.2rem 0 0}
.bar{height:8px;border-radius:99px;background:#ffffff14;overflow:hidden;margin:4px 0 10px}
.bar>i{display:block;height:100%;border-radius:99px}
.row{display:flex;justify-content:space-between;color:#cbd5e1;font-size:.85rem}
.ind{display:flex;gap:10px;align-items:flex-start;padding:9px 12px;margin:6px 0;
  border-radius:12px;background:#ffffff08;color:#e2e8f0;font-size:.9rem}
.tag{font-size:.62rem;font-weight:700;padding:2px 7px;border-radius:6px;color:#0b1220;flex:none}
.hint{color:#64748b;text-align:center;padding:50px 10px}
h3.s{color:#e2e8f0;margin:18px 0 6px;font-size:.95rem;letter-spacing:.04em}
button.primary{background:linear-gradient(90deg,#6366f1,#06b6d4)!important;border:0!important}
"""

EXAMPLES = [
    ["ASSUNTO: Banco do Brasil - Acesso suspeito | CORPO: Detectamos um acesso suspeito. Atualize seus dados imediatamente para evitar bloqueio: http://bb-seguro-atualiza.top/login"],
    ["ASSUNTO: Você ganhou um prêmio! | CORPO: PARABÉNS!!! Sorteio exclusivo, ganhe cupom de desconto grátis só hoje: https://bit.ly/premio-agora"],
    ["Bom dia, segue em anexo a ata da reunião de ontem e o relatório do projeto. Qualquer dúvida, fico à disposição. Atenciosamente, Marcos"],
    ["ASSUNTO: Nubank aviso importante | CORPO: Sua conta será suspensa em 24h. Confirme seu CPF e senha em http://192.168.4.7/nubank-verificar"],
]


def _bars(probs: dict[str, float]) -> str:
    out = ""
    for k in ("Phishing", "Spam", "Legitimo"):
        v = probs.get(k, 0) * 100
        out += (f"<div class='row'><span>{ICON[k]} {LABEL_PT[k]}</span><span>{v:.1f}%</span></div>"
                f"<div class='bar'><i style='width:{v:.1f}%;background:{COLORS[k]}'></i></div>")
    return out


MAX_INPUT_CHARS = 20_000


def render(text: str) -> str:
    if not text or not text.strip():
        return "<div class='glass hint'>🛡️ Cole uma mensagem ou URL e clique em <b>Analisar</b>.</div>"
    if len(text) > MAX_INPUT_CHARS:
        return f"<div class='glass hint'>⚠️ Entrada muito grande ({len(text)} caracteres). Limite máximo: {MAX_INPUT_CHARS} caracteres.</div>"
    a = analyze(text)
    c = COLORS[a.label]
    rcolor = "#22c55e" if a.risk < 25 else "#f59e0b" if a.risk < 50 else "#f97316" if a.risk < 75 else "#ef4444"
    inds = "".join(
        f"<div class='ind'><span class='tag' style='background:{SEV[s][0]}'>{SEV[s][1]}</span>"
        f"<span>{html.escape(t)}</span></div>" for s, t in a.indicators)
    return f"""
<div class='glass'>
  <div class='verdict'>
    <div class='gauge' style='--p:{a.risk};--c:{rcolor}'><div><span><b>{a.risk}</b><br><small>RISCO</small></span></div></div>
    <div><p class='vlabel' style='color:{c}'>{ICON[a.label]} {LABEL_PT[a.label].upper()}</p>
    <p class='vsub'>Confiança do modelo: {a.confidence*100:.1f}% · Nível de risco: <b style='color:{rcolor}'>{a.level}</b></p></div>
  </div>
  <h3 class='s'>PROBABILIDADES</h3>{_bars(a.probs)}
  <h3 class='s'>INDICADORES DE AMEAÇA</h3>{inds}
</div>"""


def metrics_md() -> str:
    if not METRICS_PATH.exists():
        return "Métricas indisponíveis. Rode `python train.py`."
    m = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    rows = "\n".join(f"| {k} | {v['precision']:.2f} | {v['recall']:.2f} | {v['f1-score']:.2f} |"
                     for k, v in m["per_class"].items())
    return (f"**Amostras:** {m['samples']} · **Acurácia (CV 5-fold):** {m['cv_accuracy']*100:.1f}% · "
            f"**F1 macro:** {m['cv_macro_f1']:.3f}\n\n| Classe | Precisão | Recall | F1 |\n|---|---|---|---|\n{rows}")


def build() -> gr.Blocks:
    load_model()
    with gr.Blocks(title="iAxSpam") as demo:
        gr.HTML(f"""<div class='hero'><h1>🛡️ iAxSpam</h1>
        <p>Detector inteligente de phishing e spam em português</p>
        <span class='pill'>ML Ensemble</span><span class='pill'>Análise de URLs</span>
        <span class='pill'>Engenharia Social</span><span class='pill'>v{__version__}</span></div>""")
        with gr.Row(equal_height=False):
            with gr.Column(scale=5):
                txt = gr.Textbox(label="Mensagem / e-mail / URL suspeita", lines=11,
                                 placeholder="Cole aqui o conteúdo para auditoria…")
                with gr.Row():
                    run = gr.Button("🔍 Analisar", variant="primary", scale=3)
                    gr.ClearButton([txt], value="Limpar", scale=1)
                gr.Examples(EXAMPLES, inputs=txt, label="Exemplos rápidos")
            with gr.Column(scale=5):
                out = gr.HTML(render(""))
        with gr.Accordion("📊 Desempenho do modelo", open=False):
            gr.Markdown(metrics_md())
        run.click(render, txt, out)
        txt.submit(render, txt, out)
    return demo


if __name__ == "__main__":
    try:
        build().launch(server_name="127.0.0.1", css=CSS, theme=gr.themes.Base(primary_hue="indigo", neutral_hue="slate"))
    except TypeError:  # Gradio < 6: css/theme ficam no Blocks
        raise
