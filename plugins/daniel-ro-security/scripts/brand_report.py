"""Daniel Ro Security Check: the branded report document.

One renderer for both checks, so a client sees the same document whether Daniel ran the outside
website check for them or they ran the Claude Code plugin themselves. It reads like a brand book:
a cover, an at-a-glance page, one card per finding, the fix plan, how the check was done and a
next step. Daniel Ro look: liquid glass, italic Archivo headlines, Switzer body, violet to indigo,
dark and light themes, prints to A4 or Letter from the browser (one section per page).

Python 3.8+, standard library only. Copy here goes in front of clients: plain words, no em dashes.
"""
import datetime as dt
import html
import re

E = lambda s: html.escape(str(s if s is not None else ""), quote=True)

WEIGHT = {"high": 15, "medium": 6, "low": 2}
RISK_LABEL = {"high": "High risk", "medium": "Medium risk", "low": "Low risk", "pass": "Good"}
EFFORT = {
    "15m": ("About 15 minutes", 15),
    "30m": ("About 30 minutes", 30),
    "1h": ("About 1 hour", 60),
    "2h": ("2 to 3 hours", 150),
    "half": ("Half a day", 240),
    "day": ("A day or more", 480),
}


def N(s):
    """Escape, and glue the last two words so no word is ever left alone on a line."""
    t = E(s).rstrip()
    i = t.rfind(" ")
    return t[:i] + "&nbsp;" + t[i + 1:] if i > 0 else t


_TOKEN = re.compile(r"[A-Za-z0-9_\-+=]{28,}")


def mask_secrets(s):
    """Last line of defence for the plugin report: anything that looks like a key (a long run of
    letters AND digits) is cut to its first 4 characters. File paths and web addresses survive."""
    def m(x):
        v = x.group(0)
        if re.search(r"\d", v) and re.search(r"[A-Za-z]", v):
            return v[:4] + "...(" + str(len(v)) + " chars)"
        return v
    return _TOKEN.sub(m, str(s))


def nice_date(iso):
    try:
        return dt.date.fromisoformat(str(iso)[:10]).strftime("%B %-d, %Y")
    except Exception:
        return str(iso or "")


def hours(minutes):
    if not minutes:
        return "no time"
    if minutes < 60:
        return f"about {minutes} minutes"
    h = int(minutes / 30 + 0.5) / 2
    if h == 1:
        return "about 1 hour"
    return f"about {h:g} hours"


def score_of(issues):
    return max(0, 100 - sum(WEIGHT.get(f["risk"], 0) for f in issues))


def verdict(score, n_issues):
    if not n_issues:
        return "Nothing to fix. Check again in a few months."
    if score >= 90:
        return "In great shape, with a few small things to tidy."
    if score >= 75:
        return "Good bones, with a few gaps to close."
    if score >= 60:
        return "Some real gaps worth fixing soon."
    if score >= 40:
        return "Real risks to fix this month."
    return "Serious risks. Fix the top three this week."


# ── Look ─────────────────────────────────────────────────────────────────────

CSS = """
:root{--bg:#0f172a;--ink:#1D1938;--card:#1e293b;--border:#334155;--text:#f1f5f9;--text2:#cbd5e1;--muted:#94a3b8;--faint:#64748b;
--accent:#8b5cf6;--grad:linear-gradient(135deg,#8b5cf6,#6366f1);
--high:#fca5a5;--high-bg:rgb(248 113 113/.16);--med:#fbbf24;--med-bg:rgb(245 158 11/.15);--low:#c7d2fe;--low-bg:rgb(165 180 252/.15);
--ok:#6ee7b7;--ok-bg:rgb(52 211 153/.14);
--gl-fill:linear-gradient(135deg,rgb(255 255 255/.12) 0%,rgb(139 92 246/.13) 30%,rgb(99 102 241/.07) 100%);
--gl-edge:rgb(167 139 250/.42);
--gl-shadow:inset 1px 1px 0 rgb(255 255 255/.4),inset -1px -1px 0 rgb(49 46 129/.18),inset 0 -18px 30px -20px rgb(139 92 246/.3),0 26px 50px -28px rgb(79 70 229/.55);
--ground:#1D1938;--track:#334155;--well:rgb(11 15 28/.45)}
@media (prefers-color-scheme:light){:root:not([data-theme="dark"]){--bg:#f4f5fa;--ink:#e9e6fb;--card:#ffffff;--border:#dde3ee;--text:#0f172a;--text2:#3f4c63;--muted:#64748b;--faint:#94a3b8;
--accent:#6d28d9;--high:#b91c1c;--high-bg:#fee2e2;--med:#92400e;--med-bg:#fdf3d8;--low:#3730a3;--low-bg:#eef0ff;--ok:#047857;--ok-bg:#d1fae5;
--gl-fill:linear-gradient(135deg,rgb(255 255 255/.8) 0%,rgb(139 92 246/.12) 40%,rgb(99 102 241/.08) 100%);--gl-edge:rgb(255 255 255/.9);
--gl-shadow:inset 1px 1px 0 rgb(255 255 255/.95),inset -1px -1px 0 rgb(99 102 241/.16),inset 0 -18px 30px -20px rgb(139 92 246/.2),0 26px 50px -28px rgb(79 70 229/.4);
--ground:#e4e0fb;--track:#dde3ee;--well:rgb(241 240 252/.7)}}
:root[data-theme="light"]{--bg:#f4f5fa;--ink:#e9e6fb;--card:#ffffff;--border:#dde3ee;--text:#0f172a;--text2:#3f4c63;--muted:#64748b;--faint:#94a3b8;
--accent:#6d28d9;--high:#b91c1c;--high-bg:#fee2e2;--med:#92400e;--med-bg:#fdf3d8;--low:#3730a3;--low-bg:#eef0ff;--ok:#047857;--ok-bg:#d1fae5;
--gl-fill:linear-gradient(135deg,rgb(255 255 255/.8) 0%,rgb(139 92 246/.12) 40%,rgb(99 102 241/.08) 100%);--gl-edge:rgb(255 255 255/.9);
--gl-shadow:inset 1px 1px 0 rgb(255 255 255/.95),inset -1px -1px 0 rgb(99 102 241/.16),inset 0 -18px 30px -20px rgb(139 92 246/.2),0 26px 50px -28px rgb(79 70 229/.4);
--ground:#e4e0fb;--track:#dde3ee;--well:rgb(241 240 252/.7)}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:linear-gradient(180deg,var(--ground),var(--bg) 70%);background-attachment:fixed;color:var(--text);
font:400 17px/1.6 Switzer,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;min-height:100vh}
body::before{content:"";position:fixed;inset:-10%;z-index:-1;pointer-events:none;
background:radial-gradient(38rem 30rem at 12% 14%,rgb(139 92 246/.30),transparent 70%),radial-gradient(34rem 28rem at 88% 26%,rgb(99 102 241/.26),transparent 70%),
radial-gradient(40rem 30rem at 70% 88%,rgb(167 139 250/.22),transparent 70%),radial-gradient(30rem 26rem at 20% 80%,rgb(79 70 229/.18),transparent 70%);
animation:drift 26s ease-in-out infinite alternate}
@keyframes drift{to{transform:translate3d(3%,-4%,0) scale(1.08)}}
@media (prefers-reduced-motion:reduce){body::before{animation:none}}
.wrap{max-width:1120px;margin:0 auto;padding:22px 24px 80px}
@media (max-width:600px){.wrap{padding:14px 16px 56px}}
h1,h2{font-family:Archivo,sans-serif;font-weight:800;font-style:italic;letter-spacing:-0.015em;text-wrap:balance;margin:0}
h1{font-size:clamp(2.4rem,7vw,5rem);line-height:1}
h2{font-size:clamp(1.8rem,4.2vw,2.8rem);line-height:1.05;margin-bottom:.7rem}
h3{font-family:Archivo,sans-serif;font-weight:800;font-style:normal;font-size:1.14rem;line-height:1.25;margin:0;text-wrap:balance;letter-spacing:-0.005em}
p,li{text-wrap:pretty}
p{margin:.45rem 0}
.eyebrow{font-weight:600;font-size:.78rem;letter-spacing:.2em;text-transform:uppercase;color:var(--accent);margin:0 0 .9rem}
.lede{color:var(--text2);font-size:1.12rem;max-width:60ch}
.small{font-size:.86rem;color:var(--muted)}
.glass,.card,.page{background:var(--gl-fill);border:1px solid var(--gl-edge);-webkit-backdrop-filter:blur(22px) saturate(175%);backdrop-filter:blur(22px) saturate(175%);box-shadow:var(--gl-shadow)}
.card{border-radius:16px;padding:22px 24px;min-width:0}
.page{position:relative;border-radius:32px;padding:56px 56px 30px;margin-top:26px;display:flex;flex-direction:column}
.page>.body{flex:1}
.page>.body>.grid:first-child{margin-top:18px}
.page>*{min-width:0}
@media (max-width:700px){.page{padding:30px 18px 20px;border-radius:24px;margin-top:18px}.card{padding:18px}}
.pfoot{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-top:40px;padding-top:14px;border-top:1px solid var(--border);font-size:.82rem;color:var(--muted)}
.bar{display:flex;align-items:center;justify-content:space-between;gap:12px}
.mark{display:flex;align-items:center;gap:10px;font-family:Archivo,sans-serif;font-weight:800;font-size:1rem;letter-spacing:.01em}
.mark i{display:inline-flex;width:30px;height:30px;border-radius:9px;background:var(--grad);color:#fff;font-style:italic;font-size:.82rem;align-items:center;justify-content:center}
.tools{display:flex;gap:8px}
.pill{font:600 .85rem Switzer,sans-serif;color:var(--text);background:var(--gl-fill);border:1px solid var(--gl-edge);border-radius:999px;padding:8px 15px;cursor:pointer}
/* cover */
.cover{min-height:min(88vh,820px)}
.cover .body{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:40px;align-items:center;margin-top:clamp(28px,7vh,72px)}
@media (max-width:860px){.cover .body{grid-template-columns:minmax(0,1fr);margin-top:28px}}
.cover h1{overflow-wrap:break-word}
.cover h1.long{font-size:clamp(2rem,5.2vw,3.6rem)}
.cover h1 .for{display:block;font-size:.42em;letter-spacing:0;color:var(--text2);margin-bottom:.35em}
.cover .lede{margin-top:20px}
.facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-top:48px}
@media (max-width:860px){.facts{grid-template-columns:repeat(2,minmax(0,1fr))}}@media (max-width:520px){.facts{grid-template-columns:minmax(0,1fr)}}
.fact{border-radius:16px;padding:14px 16px}
.fact span{display:block;font-size:.72rem;letter-spacing:.16em;text-transform:uppercase;color:var(--muted);font-weight:600}
.fact b{display:block;font-weight:600;margin-top:4px;overflow-wrap:anywhere}
.scorecard{border-radius:24px;padding:26px}
.ring{position:relative;width:168px;height:168px}
.ring svg{transform:rotate(-90deg);display:block}
.ring .n{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.ring .n b{font-family:Archivo,sans-serif;font-weight:800;font-style:italic;font-size:3.2rem;line-height:1}
.ring .n span{font-size:.8rem;color:var(--muted)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.chip{max-width:100%;overflow:hidden;text-overflow:ellipsis;display:inline-flex;align-items:center;gap:6px;font-weight:600;font-size:.8rem;border-radius:999px;padding:5px 12px;white-space:nowrap}
.chip.high{color:var(--high);background:var(--high-bg)}.chip.medium{color:var(--med);background:var(--med-bg)}
.chip.low{color:var(--low);background:var(--low-bg)}.chip.pass{color:var(--ok);background:var(--ok-bg)}
.chip.plain{color:var(--text2);background:var(--well);border:1px solid var(--border)}
/* the colour page */
.page.colour{background:linear-gradient(135deg,#7c3aed 0%,#6366f1 100%);border-color:rgb(255 255 255/.28);color:#fff}
.page.colour .eyebrow{color:#e9d5ff}
.page.colour .pfoot{color:rgb(255 255 255/.75);border-color:rgb(255 255 255/.25)}
.page.colour .card{background:linear-gradient(135deg,rgb(255 255 255/.22),rgb(255 255 255/.08));border-color:rgb(255 255 255/.4);box-shadow:inset 1px 1px 0 rgb(255 255 255/.45),0 24px 40px -26px rgb(30 27 75/.6)}
.page.colour .lede,.page.colour p{color:rgb(255 255 255/.92)}
.page.colour .chip.high{color:#7f1d1d;background:#fecaca}.page.colour .chip.medium{color:#78350f;background:#fde68a}.page.colour .chip.low{color:#312e81;background:#e0e7ff}
.page.colour .chip.plain{color:#fff;background:rgb(255 255 255/.16);border-color:rgb(255 255 255/.3)}
.verdict{font-size:clamp(2.2rem,5.6vw,4rem);line-height:1.02;max-width:18ch;margin:6px 0 18px}
.glance{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);gap:18px;margin-top:34px}
@media (max-width:860px){.glance{grid-template-columns:minmax(0,1fr)}}
.col-title{font-weight:600;font-size:.76rem;letter-spacing:.18em;text-transform:uppercase;margin:0 0 12px;opacity:.85}
.stack{display:grid;grid-template-columns:minmax(0,1fr);gap:12px}
.row{display:flex;gap:14px;align-items:flex-start}
.row>div{min-width:0}
.badge{flex:none;display:inline-flex;align-items:center;justify-content:center;width:36px;height:36px;border-radius:999px;background:var(--grad);color:#fff;font-weight:600;font-size:.95rem}
.page.colour .badge{background:#fff;color:#5b21b6}
.tick{flex:none;width:24px;height:24px;border-radius:999px;background:var(--ok-bg);color:var(--ok);display:inline-flex;align-items:center;justify-content:center;font-weight:700;font-size:.8rem;margin-top:2px}
.page.colour .tick{background:rgb(255 255 255/.92);color:#047857}
/* findings */
.grid{display:grid;gap:18px}
.grid.two{grid-template-columns:repeat(2,minmax(0,1fr))}
.grid.three{grid-template-columns:repeat(3,minmax(0,1fr))}
@media (max-width:860px){.grid.two,.grid.three{grid-template-columns:minmax(0,1fr)}}
.finding{display:flex;flex-direction:column;gap:10px}
.finding .head{display:flex;gap:14px;align-items:flex-start}
.finding .area{font-size:.72rem;letter-spacing:.16em;text-transform:uppercase;color:var(--muted);font-weight:600;margin-bottom:4px}
.finding .label{font-weight:600;font-size:.74rem;text-transform:uppercase;letter-spacing:.14em;color:var(--accent);margin-top:4px}
.finding p{margin:0;color:var(--text2)}
.meta{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:6px}
.meta div{background:var(--well);border:1px solid var(--border);border-radius:12px;padding:9px 12px;min-width:0}
.meta span{display:block;font-size:.7rem;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);font-weight:600}
.meta b{display:block;font-weight:600;font-size:.92rem}
.ev{display:flex;flex-wrap:wrap;gap:6px;border-top:1px solid var(--border);padding-top:10px}
.evc{font:500 .76rem/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);background:var(--well);border-radius:8px;padding:2px 8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}
.group{margin-top:34px}
.group:first-child{margin-top:8px}
.ghead{display:flex;align-items:center;gap:12px;margin-bottom:14px}
.ghead h3{font-size:1.25rem}
/* panels */
.status{display:inline-flex;align-items:center;gap:8px;font-weight:600;font-size:.84rem;border-radius:999px;padding:5px 12px;margin:10px 0 8px}
.status::before{content:"";width:8px;height:8px;border-radius:999px;background:currentColor}
.status.good{color:var(--ok);background:var(--ok-bg)}.status.part{color:var(--med);background:var(--med-bg)}.status.bad{color:var(--high);background:var(--high-bg)}
.map{display:grid;grid-template-columns:260px minmax(0,1fr);gap:22px;align-items:start;margin-top:22px}
@media (max-width:860px){.map{grid-template-columns:minmax(0,1fr)}}
.root{border-radius:20px;padding:22px}
.root .big{font-family:Archivo,sans-serif;font-weight:800;font-style:italic;font-size:2.6rem;line-height:1}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px}
.tile{border-radius:14px;padding:11px 14px;min-width:0;display:flex;flex-direction:column;gap:6px}
.tile code{font:600 .84rem/1.35 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;color:var(--text)}
.tile .chip{align-self:flex-start;font-size:.72rem;padding:3px 10px}
.tile.here{border-color:var(--accent)}
/* plan */
@media (max-width:1100px){.grid.three.plan{grid-template-columns:minmax(0,1fr)}.page{padding-left:40px;padding-right:40px}}
.phase{display:flex;flex-direction:column;gap:12px}
.phase .when{font-family:Archivo,sans-serif;font-weight:800;font-style:italic;font-size:1.6rem;line-height:1.05}
.phase ol{list-style:none;margin:0;padding:0;display:grid;gap:8px}
.phase li{display:flex;gap:10px;align-items:flex-start;color:var(--text2);margin:0;font-size:.95rem}
.phase li .num{flex:none;font-weight:600;font-size:.78rem;color:var(--accent);background:var(--well);border:1px solid var(--border);border-radius:999px;min-width:28px;height:24px;display:inline-flex;align-items:center;justify-content:center}
.phase li .t{flex:1;min-width:0}
.phase li .e{flex:none;font-size:.8rem;color:var(--muted);white-space:nowrap}
.phase .total{margin-top:auto;border-top:1px solid var(--border);padding-top:12px;display:flex;justify-content:space-between;gap:10px;font-weight:600}
.sum{display:flex;flex-wrap:wrap;gap:14px;margin-top:20px}
.sum .card{flex:1 1 220px}
.sum b{font-family:Archivo,sans-serif;font-weight:800;font-style:italic;font-size:2rem;display:block;line-height:1.1}
/* closing */
.next{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:26px;align-items:end}
@media (max-width:760px){.next{grid-template-columns:minmax(0,1fr)}}
.btn{display:inline-block;background:var(--grad);color:#fff;font-weight:600;border-radius:999px;padding:14px 26px;text-decoration:none;white-space:nowrap;box-shadow:0 14px 30px -14px rgb(99 102 241/.8)}
.page.colour .btn{background:#fff;color:#4c1d95}
ul.clean{padding-left:1.1rem;margin:.4rem 0}ul.clean li{margin:.3rem 0;color:var(--text2)}
.sign .line{border-bottom:1px solid var(--border);height:46px;display:flex;align-items:flex-end;margin:10px 0}
.sign .line span{font-size:.78rem;color:var(--muted);padding-bottom:4px}
@page{size:auto;margin:12mm}
@media print{
:root,:root[data-theme]{--bg:#fff;--ink:#fff;--card:#fff;--border:#dde3ee;--text:#0f172a;--text2:#3f4c63;--muted:#64748b;--accent:#6d28d9;
--high:#b91c1c;--high-bg:#fee2e2;--med:#92400e;--med-bg:#fdf3d8;--low:#3730a3;--low-bg:#eef0ff;--ok:#047857;--ok-bg:#d1fae5;--well:#f6f5fd;--track:#e5e7eb}
html,body{background:#fff!important;font-size:14px}
body::before,.tools{display:none}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.wrap{max-width:none;padding:0}
.page{break-before:page;margin:0;border-radius:0;border:0;box-shadow:none;backdrop-filter:none;-webkit-backdrop-filter:none;background:#fff;padding:4mm 2mm 0;min-height:auto}
.page.first{break-before:auto}
.page.colour{background:linear-gradient(135deg,#7c3aed,#6366f1)!important;border-radius:18px;padding:12mm 10mm 6mm}
.card,.glass,.tile,.fact,.root,.scorecard{box-shadow:none;backdrop-filter:none;-webkit-backdrop-filter:none;background:#fff;border:1px solid #dde3ee}
.page.colour .card{background:rgb(255 255 255/.16);border-color:rgb(255 255 255/.45)}
.card,.tile,.phase li,.row{break-inside:avoid}
.cover{min-height:auto}.cover .body{margin-top:18mm}
h1{font-size:3.4rem}h2{font-size:2.1rem}
.btn{box-shadow:none}
a{color:inherit}
.grid.two,.glance{grid-template-columns:repeat(2,minmax(0,1fr))}.grid.three{grid-template-columns:repeat(3,minmax(0,1fr))}.grid.three.plan{grid-template-columns:minmax(0,1fr)}.page{padding-left:2mm;padding-right:2mm}
.cover .body{grid-template-columns:minmax(0,1fr) 230px}.facts{grid-template-columns:repeat(4,minmax(0,1fr))}.map{grid-template-columns:200px minmax(0,1fr)}
.ring{transform:scale(.8);transform-origin:left top;margin-bottom:-30px}
}
"""

JS = """
(function(){var r=document.documentElement,b=document.getElementById('theme');
function cur(){return r.getAttribute('data-theme')||(matchMedia('(prefers-color-scheme: light)').matches?'light':'dark')}
function lab(){b.textContent=cur()==='dark'?'Light mode':'Dark mode'}
try{var s=localStorage.getItem('drs-theme');if(s)r.setAttribute('data-theme',s)}catch(e){}
lab();b.addEventListener('click',function(){var n=cur()==='dark'?'light':'dark';r.setAttribute('data-theme',n);try{localStorage.setItem('drs-theme',n)}catch(e){}lab()});
document.getElementById('pdf').addEventListener('click',function(){window.print()});})();
"""


# ── Building blocks ──────────────────────────────────────────────────────────

class Doc:
    """Numbers the pages and writes the running footer, like the brand guide."""

    def __init__(self, name, kind="Security check"):
        self.name, self.kind, self.n = name, kind, 0

    def page(self, inner, eyebrow="", title="", cls=""):
        self.n += 1
        first = " first" if self.n == 1 else ""
        head = (f'<p class="eyebrow">{E(eyebrow)}</p>' if eyebrow else "") + (f"<h2>{N(title)}</h2>" if title else "")
        return (f'<section class="page{first} {cls}">{head}<div class="body">{inner}</div>'
                f'<footer class="pfoot"><span>Daniel Ro &middot; {E(self.kind)} &middot; {E(self.name)}</span>'
                f'<span>{self.n:02d}</span></footer></section>')


def ring(score):
    c = 2 * 3.14159 * 70
    off = c * (1 - max(0, min(100, score)) / 100)
    return (f'<div class="ring"><svg width="168" height="168" viewBox="0 0 168 168" aria-hidden="true">'
            f'<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#8b5cf6"/>'
            f'<stop offset="1" stop-color="#6366f1"/></linearGradient></defs>'
            f'<circle cx="84" cy="84" r="70" fill="none" stroke="var(--track)" stroke-width="13"/>'
            f'<circle cx="84" cy="84" r="70" fill="none" stroke="url(#g)" stroke-width="13" stroke-linecap="round" '
            f'stroke-dasharray="{c:.1f}" stroke-dashoffset="{off:.1f}"/></svg>'
            f'<div class="n"><b>{score}</b><span>out of 100</span></div></div>')


def counts_chips(c):
    return (f'<div class="chips"><span class="chip high">{c["high"]} high</span><span class="chip medium">{c["medium"]} medium</span>'
            f'<span class="chip low">{c["low"]} low</span><span class="chip pass">{c["pass"]} good</span></div>')


def cover(doc, eyebrow, title_for, title, lede, score, counts, facts):
    fact_html = "".join(f'<div class="glass fact"><span>{E(k)}</span><b>{N(v)}</b></div>' for k, v in facts)
    # Simple, explicit markup (the cover is the one page with no running headline).
    plain = re.sub(r"<[^>]+>|&[a-z]+;", "", title)
    long = ' class="long"' if len(plain) > 12 or max((len(w) for w in plain.split()), default=0) > 11 else ""
    doc.n += 1
    return (f'<section class="page first cover">'
            f'<div class="bar"><span class="mark"><i>DR</i>Daniel Ro</span>'
            f'<span class="chip plain">{E(eyebrow)}</span></div>'
            f'<div class="body"><div>'
            f'<p class="eyebrow">Security check</p>'
            f'<h1{long}><span class="for">{N(title_for)}</span>{title}</h1>'
            f'<p class="lede">{N(lede)}</p></div>'
            f'<div class="glass scorecard">{ring(score)}{counts_chips(counts)}</div></div>'
            f'<div class="facts">{fact_html}</div>'
            f'<footer class="pfoot"><span>Daniel Ro &middot; {E(doc.kind)} &middot; {E(doc.name)}</span>'
            f'<span>{doc.n:02d}</span></footer></section>')


def glance(doc, score, issues, good, numbers):
    top = issues[:3]
    if top:
        tops = "".join(f'<div class="card row"><span class="badge">{numbers[id(f)]}</span><div><h3>{N(f["title"])}</h3>'
                       f'<div class="chips" style="margin-top:8px"><span class="chip {f["risk"]}">{RISK_LABEL[f["risk"]]}</span>'
                       f'<span class="chip plain">{E(f.get("effort", ""))}</span></div></div></div>' for f in top)
    else:
        tops = '<div class="card"><p>Nothing needs fixing right now.</p></div>'
    goods = "".join(f'<div class="row"><span class="tick">&#10003;</span><p style="margin:0">{N(g)}</p></div>' for g in good[:6])
    if not goods:
        goods = '<p>We will list what is working once the first fixes are in.</p>'
    inner = (f'<p class="eyebrow">At a glance</p><h2 class="verdict">{N(verdict(score, len(issues)))}</h2>'
             f'<div class="glance"><div><p class="col-title">Fix these first</p><div class="stack">{tops}</div></div>'
             f'<div><p class="col-title">Already good</p><div class="card stack">{goods}</div></div></div>')
    return doc.page(inner, cls="colour")


def finding_card(f, n, show_area=True):
    area = f'<div class="area">{E(f.get("area", ""))}</div>' if show_area and f.get("area") else ""
    ev = f.get("where") or f.get("evidence") or ""
    if isinstance(ev, (list, tuple)):
        items = [str(x) for x in ev]
    elif ", " in str(ev) and len(str(ev)) > 60:
        items = [x.strip() for x in str(ev).split(", ") if x.strip()]
    else:
        items = [str(ev)] if ev else []
    ev_html = ('<div class="ev">' + "".join(f'<span class="evc" title="{E(x)}">{E(x)}</span>' for x in items[:24])
               + (f'<span class="evc">+{len(items) - 24} more</span>' if len(items) > 24 else "") + "</div>") if items else ""
    return (f'<article class="card finding"><div class="head"><span class="badge">{n}</span><div style="min-width:0">{area}'
            f'<h3>{N(f["title"])}</h3></div></div>'
            f'<div><span class="chip {f["risk"]}">{RISK_LABEL[f["risk"]]}</span></div>'
            f'<div class="label">What it means</div><p>{N(f.get("plain", ""))}</p>'
            f'<div class="label">The fix</div><p>{N(f.get("fix", ""))}</p>'
            f'<div class="meta"><div><span>Who does it</span><b>{N(f.get("who") or "Your web person")}</b></div>'
            f'<div><span>Effort</span><b>{E(f.get("effort", ""))}</b></div></div>{ev_html}</article>')


def findings_pages(doc, issues, numbers):
    """One page per risk level, cards in a two-column grid, numbered in the same order as the plan."""
    out = []
    for risk, title, intro in [
        ("high", "Fix these this week", "These are the ones a scammer or a robot can use today."),
        ("medium", "Fix these this month", "Real gaps, but someone has to work a little to use them."),
        ("low", "Tidy these when you can", "Small things. Each one makes the others harder to use."),
    ]:
        items = [f for f in issues if f["risk"] == risk]
        if not items:
            continue
        cards = "".join(finding_card(f, numbers[id(f)]) for f in items)
        out.append(doc.page(f'<p class="lede">{N(intro)}</p><div class="grid two" style="margin-top:22px">{cards}</div>',
                            eyebrow=f"What we found · {RISK_LABEL[risk]}", title=title))
    return out


def fix_plan(doc, issues, numbers, note):
    phases = []
    total = 0
    for risk, when in [("high", "This week"), ("medium", "This month"), ("low", "When you can")]:
        items = [f for f in issues if f["risk"] == risk]
        if not items:
            continue
        mins = sum(f.get("effort_minutes", 0) for f in items)
        total += mins
        lis = "".join(f'<li><span class="num">{numbers[id(f)]}</span><span class="t">{N(f["title"])}</span>'
                      f'<span class="e">{E(short_effort(f))}</span></li>' for f in items)
        phases.append(f'<div class="card phase"><span class="chip {risk}" style="align-self:flex-start">{RISK_LABEL[risk]}</span>'
                      f'<div class="when">{E(when)}</div><ol>{lis}</ol>'
                      f'<div class="total"><span>{len(items)} fix{"es" if len(items) != 1 else ""}</span><span>{E(hours(mins))}</span></div></div>')
    who = {}
    for f in issues:
        k = f.get("who") or "Your web person"
        who[k] = who.get(k, 0) + f.get("effort_minutes", 0)
    who_html = "".join(f'<div class="card"><span class="small">{E(k)}</span><b>{E(hours(v).replace("about ", ""))}</b></div>'
                       for k, v in sorted(who.items(), key=lambda kv: -kv[1]))
    inner = (f'<p class="lede">{N(note)}</p>'
             f'<div class="grid three plan" style="margin-top:22px;align-items:start">{"".join(phases)}</div>'
             f'<div class="sum"><div class="card"><span class="small">All fixes together</span><b>{E(hours(total).replace("about ", ""))}</b></div>'
             f'{who_html}</div>')
    return doc.page(inner, eyebrow="The fix plan", title="What to do, in order")


def short_effort(f):
    m = f.get("effort_minutes", 0)
    return {15: "15 min", 30: "30 min", 60: "1 hr", 150: "2 to 3 hrs", 240: "half day", 480: "1 day+"}.get(m, f.get("effort", ""))


def next_step(doc, title, text, button_label, button_url):
    btn = f'<a class="btn" href="{E(button_url)}">{E(button_label)}</a>' if button_url else ""
    inner = (f'<div class="next"><div><p class="eyebrow">Next step</p><h2>{N(title)}</h2>'
             f'<p class="lede">{N(text)}</p></div><div>{btn}</div></div>')
    return doc.page(inner, cls="colour")


def number_issues(issues):
    return {id(f): i for i, f in enumerate(issues, 1)}


def shell(title, description, og_title, body):
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{E(title)}</title>
<meta name="description" content="{E(description)}">
<meta name="robots" content="noindex,nofollow">
<meta property="og:title" content="{E(og_title)}">
<meta property="og:description" content="{E(description)}">
<meta name="twitter:card" content="summary">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Archivo:ital,wght@0,800;1,800&display=swap" rel="stylesheet">
<link href="https://api.fontshare.com/v2/css?f[]=switzer@400,600&display=swap" rel="stylesheet">
<style>{CSS}</style></head>
<body><div class="wrap">
<div class="bar tools" style="justify-content:flex-end"><button class="pill" id="pdf" type="button">Save as PDF</button><button class="pill" id="theme" type="button">Light mode</button></div>
{body}
</div><script>{JS}</script></body></html>"""


# ── The plugin's report (inside check, run by the client in their own Claude Code) ──────────

def render_inside(r):
    """r is the JSON Claude writes after confirming every finding (see SKILL.md, Step 5)."""
    r = _masked(r)
    name = r.get("business") or r.get("project") or "Your project"
    when_h = nice_date(r.get("date") or dt.date.today().isoformat())
    issues = []
    for f in r.get("findings", []):
        f = dict(f)
        f["risk"] = (f.get("risk") or "low").lower()
        if f["risk"] not in WEIGHT:
            f["risk"] = "low"
        label, mins = EFFORT.get(f.get("effort"), (f.get("effort") or "About 30 minutes", f.get("effort_minutes") or 30))
        f["effort"], f["effort_minutes"] = label, mins
        f.setdefault("who", "Claude Code, with your yes")
        issues.append(f)
    order = {"high": 0, "medium": 1, "low": 2}
    issues.sort(key=lambda f: order[f["risk"]])
    good = [str(g) for g in r.get("good", [])]
    counts = {k: sum(1 for f in issues if f["risk"] == k) for k in ("high", "medium", "low")}
    counts["pass"] = len(good)
    score = score_of(issues)
    numbers = number_issues(issues)
    doc = Doc(name, "Security check")
    looked = r.get("scope") or []
    facts = [("Prepared by", "Daniel Ro Security Check"), ("For", r.get("owner") or name),
             ("Checked", r.get("folder") or r.get("project") or "Your project"),
             ("Type of check", "Inside check, read only" + (" + server" if r.get("server") else ""))]
    summary = (f"{counts['high']} high, {counts['medium']} medium and {counts['low']} low risk items in your code"
               f"{' and server' if r.get('server') else ''}. Fixing all of them is "
               f"{hours(sum(f['effort_minutes'] for f in issues))} of work.") if issues else \
        "We found nothing that needs fixing. Run it again after your next big change."
    pages = [cover(doc, when_h, "How safe is", f"{E(name)}?", summary, score, counts, facts),
             glance(doc, score, issues, good, numbers)]
    pages += findings_pages(doc, issues, numbers)
    if looked or r.get("server"):
        tiles = "".join(f'<div class="glass tile"><code>{E(x)}</code></div>' for x in looked)
        if r.get("server"):
            tiles += f'<div class="glass tile here"><code>{E(r["server"])}</code><span class="chip plain">Server</span></div>'
        pages.append(doc.page(f'<p class="lede">{N("Everything this check read. Nothing outside these was opened.")}</p>'
                              f'<div class="tiles" style="margin-top:20px">{tiles}</div>',
                              eyebrow="Where we looked", title="Your projects and server"))
    if issues:
        pages.append(fix_plan(doc, issues, numbers,
                              "Start at the top. Say \"fix number 1\" in Claude Code and it fixes that one item, shows you what "
                              "changed and asks before the next one."))
    dropped = r.get("dropped_false_alarms", 0)
    pages.append(doc.page(
        '<div class="grid two">'
        '<div class="card"><h3>What this check did</h3><ul class="clean">'
        '<li>Read the code, settings and git history in the folders listed in this report.</li>'
        + ('<li>Ran a read-only checklist on your server.</li>' if r.get("server") else "")
        + f'<li>Opened every flagged spot and dropped {int(dropped)} false alarm{"s" if dropped != 1 else ""}.</li></ul></div>'
        '<div class="card"><h3>What it never does</h3><ul class="clean">'
        '<li>Change, delete, commit or deploy anything without your yes for that one fix.</li>'
        '<li>Show a password or key. You only see the file, the line and the first 4 characters.</li>'
        '<li>Look at anything you did not point it at.</li></ul></div></div>'
        '<p class="small" style="margin-top:18px">This report lists your weak spots. Keep it private and never put it in a public repo.</p>',
        eyebrow="How this check was done", title="Read only, from start to finish"))
    pages.append(next_step(doc, "Fix number 1 first",
                           "Go back to Claude Code and say \"fix number 1\". One fix at a time, each with your yes. "
                           "Stuck on one, or want it done for you? Daniel can help.",
                           "Talk to Daniel", r.get("contact_url") or "https://danielroai.com"))
    return shell("Security Check Report", f"{name} security check, {when_h}", f"Security check: {name}", "\n".join(pages))


def _masked(x):
    if isinstance(x, dict):
        return {k: _masked(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_masked(v) for v in x]
    if isinstance(x, str):
        return mask_secrets(x)
    return x


def main():
    import argparse
    import json
    import os
    import sys
    import webbrowser
    ap = argparse.ArgumentParser(description="Turn the confirmed findings JSON into the branded Daniel Ro report.")
    ap.add_argument("findings_json")
    ap.add_argument("--out", default=os.path.join(os.path.expanduser("~"), "Downloads", "Daniel Ro Security Check"))
    ap.add_argument("--no-open", action="store_true")
    a = ap.parse_args()
    with open(a.findings_json) as f:
        r = json.load(f)
    os.makedirs(a.out, exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "-", (r.get("project") or "project").lower()).strip("-") or "project"
    path = os.path.join(a.out, f"{slug}-security-check-{(r.get('date') or dt.date.today().isoformat())[:10]}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_inside(r))
    print(path)
    if not a.no_open:
        try:
            webbrowser.open("file://" + os.path.abspath(path))
        except Exception as e:
            print(f"Could not open the browser ({e}). Open the file above by hand.", file=sys.stderr)


if __name__ == "__main__":
    main()
