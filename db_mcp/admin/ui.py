"""Shared Admin UI chrome (IBM Plex Sans, rail nav)."""

from __future__ import annotations

from html import escape

CSS = """
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&display=swap');
:root {
  --ink:#142033; --muted:#62708a; --line:#d7deea; --bg:#e6ebf3; --rail:#0f1a2b;
  --rail-text:#c5d0e4; --card:#fff; --accent:#0b5fff; --accent-soft:#e8f0ff;
  --danger:#b42318; --ok:#067647; --warn:#b54708;
}
* { box-sizing:border-box; }
body { margin:0; font-family:"IBM Plex Sans",system-ui,sans-serif; background:var(--bg); color:var(--ink); min-height:100vh; }
a { color:var(--accent); text-decoration:none; }
a:hover { text-decoration:underline; }
.shell { display:grid; grid-template-columns:232px 1fr; min-height:100vh; }
.rail { background:linear-gradient(180deg,#121f33,#0c1524); color:var(--rail-text); padding:22px 14px; }
.rail .brand { color:#fff; font-weight:700; letter-spacing:-.02em; font-size:1.05rem; padding:4px 10px 18px; }
.rail nav a { display:block; padding:10px 12px; border-radius:8px; color:var(--rail-text); margin-bottom:4px; transition:background .15s ease, color .15s ease; }
.rail nav a:hover { background:rgba(255,255,255,.06); text-decoration:none; color:#fff; }
.rail nav a.active { background:rgba(11,95,255,.22); color:#fff; font-weight:600; }
.top { display:flex; justify-content:space-between; align-items:center; padding:16px 28px; background:rgba(255,255,255,.72); border-bottom:1px solid var(--line); backdrop-filter:blur(8px); }
.top .who { color:var(--muted); font-size:.9rem; }
.content { padding:24px 28px 48px; animation:rise .28s ease; }
@keyframes rise { from { opacity:0; transform:translateY(8px);} to { opacity:1; transform:none;} }
.card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:22px; box-shadow:0 10px 28px rgba(20,32,51,.04); }
h1 { margin:0 0 8px; font-size:1.45rem; letter-spacing:-.02em; }
h2 { margin:0 0 12px; font-size:1.05rem; }
.hint { color:var(--muted); font-size:.92rem; line-height:1.45; margin:0 0 16px; }
.stats { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:14px; margin-bottom:18px; }
.stat { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px 18px; }
.stat .n { font-size:1.6rem; font-weight:700; letter-spacing:-.03em; }
.stat .l { color:var(--muted); font-size:.85rem; margin-top:2px; }
table { width:100%; border-collapse:collapse; }
th, td { text-align:left; padding:11px 8px; border-bottom:1px solid var(--line); font-size:.93rem; vertical-align:top; }
th { color:var(--muted); font-weight:500; font-size:.8rem; text-transform:uppercase; letter-spacing:.04em; }
tr { transition:background .12s ease; }
tbody tr:hover { background:var(--accent-soft); }
label { display:block; margin:12px 0 5px; font-size:.85rem; font-weight:500; }
input, select, textarea { width:100%; padding:10px 12px; border:1px solid var(--line); border-radius:9px; font:inherit; background:#fff; }
input:focus, select:focus, textarea:focus { outline:2px solid rgba(11,95,255,.25); border-color:var(--accent); }
.row { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
button, .btn { display:inline-block; margin-top:14px; margin-right:8px; padding:10px 14px; border:0; border-radius:9px; background:var(--accent); color:#fff; font-weight:600; cursor:pointer; font:inherit; text-decoration:none; transition:transform .12s ease, box-shadow .12s ease; }
button:hover, .btn:hover { transform:translateY(-1px); box-shadow:0 6px 14px rgba(11,95,255,.22); text-decoration:none; color:#fff; }
.btn.secondary { background:#51607a; }
.btn.danger { background:var(--danger); }
.btn.ghost { background:transparent; color:var(--accent); border:1px solid var(--line); }
.err { color:var(--danger); }
.ok { color:var(--ok); }
.badge { display:inline-block; padding:2px 8px; border-radius:999px; background:var(--accent-soft); color:var(--accent); font-size:.78rem; font-weight:600; }
.badge.muted { background:#eef1f6; color:var(--muted); }
.badge.danger { background:#fee4e2; color:var(--danger); }
.badge.ok { background:#dcfae6; color:var(--ok); }
.filters { display:flex; flex-wrap:wrap; gap:10px; margin-bottom:14px; align-items:end; }
.filters label { margin:0; }
.filters input, .filters select { width:auto; min-width:160px; }
.pager { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-top:16px; color:var(--muted); font-size:.9rem; }
.pager .btn { margin-top:0; }
.pager .btn[aria-disabled="true"] { opacity:.45; pointer-events:none; }
.pager .pages { display:flex; flex-wrap:wrap; gap:4px; }
.pager .pages a, .pager .pages span {
  display:inline-flex; min-width:34px; height:34px; align-items:center; justify-content:center;
  border-radius:8px; border:1px solid var(--line); color:var(--ink); background:#fff; text-decoration:none;
  font-size:.85rem; font-weight:500;
}
.pager .pages a:hover { background:var(--accent-soft); border-color:var(--accent); color:var(--accent); }
.pager .pages span.current { background:var(--accent); border-color:var(--accent); color:#fff; }
@media (max-width:900px) {
  .shell { grid-template-columns:1fr; }
  .rail { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .rail nav { display:flex; flex-wrap:wrap; gap:4px; }
  .stats { grid-template-columns:1fr; }
  .row { grid-template-columns:1fr; }
}
"""

ADMIN_PREFIX = "/admin"


def shell(title: str, body: str, *, email: str = "user", active: str, prefix: str = ADMIN_PREFIX) -> str:
    def link(href: str, label: str, key: str) -> str:
        cls = "active" if active == key else ""
        return f'<a class="{cls}" href="{prefix}{href}">{label}</a>'

    nav = (
        link("/", "Dashboard", "dash")
        + link("/infras", "Infras", "infras")
        + link("/performance", "Performance", "perf")
        + link("/policy", "Policy", "policy")
        + link("/audit", "Audit", "audit")
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{escape(title)} — multi-dbs-mcp</title><style>{CSS}</style></head>
<body><div class="shell">
  <aside class="rail"><div class="brand">multi-dbs-mcp</div><nav>{nav}</nav></aside>
  <div>
    <div class="top"><div>{escape(title)}</div><div class="who">{escape(email or "user")}</div></div>
    <div class="content">{body}</div>
  </div>
</div></body></html>"""
