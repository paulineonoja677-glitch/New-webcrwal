# Koma Site Builder

Paste a realtor's website address, get a **koma-bundle.zip** containing:

| File | What it is |
|------|------------|
| `website.zip` | Rebuilt, restyled site: every crawled page, nav, footer, downloaded images, a filterable Properties page |
| `memory.json` | `public_profile` memory for the Koma call agent (about, contact, areas, services, properties, FAQs, page summaries) |
| `report.txt`  | What was found, gaps filled with "Not specified", and Koma's validation result |

No AI key is needed. It is rule based, and runs on Render's free plan (one build at a time, 15 pages, 80 images).

## Deploy on Render
1. Push this folder to GitHub.
2. Render → New → Blueprint → pick the repo (it reads `render.yaml`).
3. Set `BUILDER_TOKEN` to a private password so strangers cannot use your scanner.
4. Open the service URL, enter the site address and **the business name exactly as registered in Koma**.

## Uploading to Koma (rules enforced by koma-backend, checked for you)
1. Upload `website.zip` first (Command Centre or Telegram), then `memory.json`. The JSON upload is rejected unless the zip is already there.
2. `public_profile.business_name` must match the registered name (case and punctuation ignored).
3. Every property `id` in the JSON must equal a `data-pid` card in the zip, and every `data-pid` card must exist in the JSON. The builder generates both from one list.
4. Do not add your own `koma.js` or `<base>` tag. Koma injects `<base href="/s/<slug>/">` and the call widget when it serves the site, so all links are relative.
5. Limits: zip ≤ 15 MB, ≤ 150 files, ≤ 24 MB unpacked, JSON ≤ 100,000 characters. SVG images are not downloaded on purpose (they can carry scripts).

## Notes
- Fetching is SSRF-safe (public hosts only, ports 80/443), honours robots.txt, and needs a permission tick box.
- JavaScript-rendered sites (pages that are empty until scripts run) will scan thinly; static and WordPress sites work best.
- Free Render sleeps after 15 minutes idle; the first request wakes it (30-60 s).
- Local test: `pip install -r requirements.txt && uvicorn app:app --reload`.
