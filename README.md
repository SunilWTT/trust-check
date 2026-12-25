# TrustCheck - Version Online (GitHub + Vercel, Python backend)

Static page (index.html + assets) and one Python function (`api/check.py`). Your API keys live only in Vercel's Environment Variables, never in GitHub or the browser.

## Run it on your PC first (VS Code)
1. Install Python 3.10+ and VS Code. Open this folder in VS Code (File > Open Folder).
2. Optional: copy `.env.example` to `.env` and paste any keys you have. (`.env` is git-ignored.) With no keys, sources show DEMO data.
3. Open the terminal in VS Code (Ctrl+`) and run:  `python dev_server.py`
4. Open http://127.0.0.1:8000

## Quick update of an existing repo (Mac terminal)
```
cd ~/"Downloads/Personal projects/trust-check"
unzip -o ~/Downloads/TrustCheck-Version-Online.zip -d /tmp/tc
cp -R /tmp/tc/TrustCheck-Online/. .
git add -A
git reset .DS_Store
git commit -m "TrustCheck update"
git push
```

## Put it on GitHub (your existing repo)
1. In VS Code: Ctrl+Shift+P > Git: Clone > your repo. (Or open the folder you already cloned.)
2. Delete the old site files, but keep the hidden `.git` folder.
3. Copy everything from this zip into the repo folder (index.html, assets, api, vercel.json, dev_server.py, .gitignore, .env.example, README.md).
4. Source Control icon > type a message > Commit > Sync Changes. (Or: git add -A, git commit -m "TrustCheck", git push.)

## Deploy on Vercel (free)
1. vercel.com > Sign Up > Continue with GitHub.
2. Add New > Project > Import your repo (allow Vercel to access it).
3. Framework Preset: Other. Leave build settings empty. Click Deploy.
4. Project > Settings > Environment Variables. Add the keys you have (names exactly):
   VT_API_KEY, ABUSEIPDB_API_KEY, ABUSECH_AUTH_KEY, IPQS_API_KEY, OTX_API_KEY
   Optional: VT_INTERVAL_SECONDS (15 for a free VirusTotal key, 0 for premium).
5. Deployments > the latest one > ... > Redeploy (needed after changing variables).
6. Open the .vercel.app address. Source pills say live (key set) or demo (no key).
Every later `git push` redeploys automatically.

## Use your GoDaddy domain
1. Vercel: Project > Settings > Domains > add trustcheck.co.in (and www.trustcheck.co.in). Vercel shows the DNS records to use.
2. GoDaddy: My Products > Domains > trustcheck.co.in > DNS. Delete the old A record for @ (GitHub 185.199.x.x or parking) and the www CNAME that points to github.io. Add the records Vercel showed you (usually A @ 76.76.21.21 and CNAME www cname.vercel-dns.com; use the exact values Vercel shows).
3. If GoDaddy won't let you edit DNS because the domain is connected to "Websites + Marketing", disconnect it there first (that dashboard > Domain).
4. Wait 10 minutes to a few hours. Vercel adds HTTPS automatically.

## Notes
- Rate limiting and result caching are best-effort in memory on Vercel, so they reset when the function restarts.
- Free tiers: VirusTotal about 4 lookups/min, 500/day; IPQualityScore a limited monthly number; check each provider's terms. Vercel's free Hobby plan is for personal, non-commercial use.
- Test each key once. The URLhaus lookup format is from its older API and the ThreatFox / URLhaus "Open on" links may need adjusting in `links()` in `api/_lib.py`.
- Edit the Privacy / Terms / Contact text in `assets/app.js` (PAGES).
- Never put keys in any file in this repo.
