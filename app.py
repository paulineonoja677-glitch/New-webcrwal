"""Koma Site Builder - web service (FastAPI). Runs on Render free tier."""
import io
import os
import re
import threading
import zipfile

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse, JSONResponse, Response

import builder

app = FastAPI(title="Koma Site Builder", docs_url=None, redoc_url=None)
TOKEN = os.environ.get("BUILDER_TOKEN", "")
gate = threading.Semaphore(1)  # free tier has 512 MB RAM: one build at a time

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Koma Site Builder</title><style>
:root{color-scheme:light dark;--bg:#f6f8fb;--card:#fff;--ink:#0f172a;--mute:#475569;--line:#dbe3ee;--ac:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#070b14;--card:#0e1524;--ink:#e8eefc;--mute:#9fb0d0;--line:#1e2a44;--ac:#6ea8ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,sans-serif}
main{max-width:620px;margin:0 auto;padding:28px 18px 60px}h1{font-size:25px;margin:0 0 6px}p{color:var(--mute);margin:0 0 16px}
form{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}
label{display:block;font-weight:600;margin:14px 0 6px}input,select{width:100%;padding:11px 12px;border-radius:10px;border:1px solid var(--line);background:var(--bg);color:var(--ink);font:inherit}
.row{display:flex;gap:10px;align-items:flex-start;margin-top:16px}.row input{width:auto;margin-top:5px}.row span{color:var(--mute);font-size:14px}
button{margin-top:18px;width:100%;padding:13px;border:0;border-radius:10px;background:var(--ac);color:#fff;font:700 16px system-ui;cursor:pointer}
button:disabled{opacity:.6}small{display:block;color:var(--mute);margin-top:12px}
</style></head><body><main><h1>Koma Site Builder</h1>
<p>Scan a realtor website. Get a restyled website.zip and a memory.json that Koma accepts.</p>
<form method="post" action="/build" onsubmit="var b=this.querySelector('button');b.disabled=true;b.textContent='Building... up to 90 seconds'">
<label for="url">Website address</label><input id="url" name="url" type="url" placeholder="https://example-realtor.com" required>
<label for="name">Business name exactly as registered in Koma</label><input id="name" name="business_name" required maxlength="80">
<label for="theme">Style</label><select id="theme" name="theme"><option value="estate">Estate (serif, green)</option><option value="atelier">Atelier (clean, warm accent)</option><option value="midnight">Midnight (dark, brass)</option></select>
__TOKEN__
<div class="row"><input id="ok" type="checkbox" name="consent" value="yes" required><span>I own this website or have the owner's permission to copy its content and images.</span></div>
<button type="submit">Build bundle</button><small>Downloads koma-bundle.zip with website.zip, memory.json and report.txt.</small></form></main></body></html>"""


@app.get("/", response_class=HTMLResponse)
def home():
    tok = '<label for="tok">Access token</label><input id="tok" name="token" type="password" required>' if TOKEN else ""
    return PAGE.replace("__TOKEN__", tok)


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/build")
def build(url: str = Form(...), business_name: str = Form(...), theme: str = Form("estate"),
          consent: str = Form(""), token: str = Form("")):
    if TOKEN and token != TOKEN:
        return JSONResponse({"error": "bad_token"}, status_code=401)
    if consent != "yes":
        return JSONResponse({"error": "permission_confirmation_required"}, status_code=400)
    name = business_name.strip()
    if len(name) < 2 or len(name) > 80 or not re.match(r"^[\w][\w .&'\u2019-]*$", name):
        return JSONResponse({"error": "invalid_business_name"}, status_code=400)
    if theme not in builder.THEMES:
        theme = "estate"
    if not gate.acquire(blocking=False):
        return JSONResponse({"error": "busy", "detail": "Another build is running. Try again in a minute."}, status_code=429)
    try:
        site_zip, memory, report, problems = builder.build(url.strip(), name, theme)
    except ValueError as e:
        return JSONResponse({"error": "build_failed", "detail": str(e)}, status_code=422)
    finally:
        gate.release()
    import json
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("website.zip", site_zip)
        z.writestr("memory.json", json.dumps(memory, ensure_ascii=False, indent=2))
        z.writestr("report.txt", report)
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "business"
    return Response(out.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="koma-bundle-{slug}.zip"',
                             "X-Koma-Validation": "passed" if not problems else "failed"})
