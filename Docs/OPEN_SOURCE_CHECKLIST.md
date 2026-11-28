# Open-source release checklist

Do every item before making the repository public. This project has handled **real secrets and
real people's data**, so the privacy steps are not optional.

## 1. Secrets — audit and rotate

Audit run 2026-11-15 (clean at that time):
- `.env` is gitignored and was **never committed**; `.env.example` holds only empty placeholders.
- None of the real secret values (GoPhish key, `PHISHGUARD_API_KEY`, VirusTotal/OTX keys, Gmail
  app password, encryption/hash keys) appear anywhere in git history.

Re-run before publishing (history can change):
```bash
# No real .env or data ever committed:
git log --all --oneline -- .env data/
# No secret value in history (each must print 0):
for v in <gophish-key> <api-key> <virustotal-key> <otx-key> "<gmail app password>"; do
  echo "$(git log --all -S "$v" --oneline | wc -l)  $v"; done
```
If any count is non-zero, the secret is in history: rewrite history (`git filter-repo`) **and**
rotate that secret — removing the commit is not enough once it has been pushed.

**Rotate these regardless**, because they have lived on this machine and in this chat:
- `PHISHGUARD_GOPHISH_API_KEY` (regenerate in GoPhish admin).
- The Gmail **app password** used by the `round1-sender` GoPhish SMTP profile (revoke in the Google
  account, issue a new one).
- `PHISHGUARD_VIRUSTOTAL_API_KEY`, `PHISHGUARD_ALIENVAULT_OTX_API_KEY` (free-tier; regenerate).
- `PHISHGUARD_API_KEY` (regenerate: `python -c "import secrets; print(secrets.token_urlsafe(32))"`).
- `PHISHGUARD_ENCRYPTION_KEY` / `PHISHGUARD_EMAIL_HASH_KEY` — only if the dev database is shared;
  rotating these makes existing encrypted emails unreadable, so rotate **with** a fresh database.

## 2. Participant data and PII (the most sensitive part)

The running system and local files hold data about 37 real participants. **None of it may be
published.**
- The Postgres database holds participant emails (encrypted) and simulation events. It lives in the
  `pgdata` Docker volume and in `data/` — both already gitignored. Confirm neither is in the repo.
- The signed consent forms (`consent form.pdf`) and the `participants_to_verify.csv` are **not** in
  the repo and must never be added. Keep them in your own secure storage.
- `PHISHGUARD_SIMULATION_CONTACT_EMAIL` is a personal address; it is only in `.env` (gitignored).
- Search the working tree before publishing:
  `grep -rinE "nansanamc\.go\.ug|ltmega13|laspallan" --exclude-dir=.git .` should return nothing
  outside `.env`/`data/` (which are gitignored).

## 3. Repository hygiene

- Add a `LICENSE` file (none yet). Pick one deliberately (MIT/Apache-2.0 are common for research
  tools; check your university's IP policy first).
- Keep `data/` and model artefacts out: the `.gitignore` already excludes `.venv*`, `.env*`,
  `/data/`. Do not commit trained models or datasets; the scripts rebuild them.
- Confirm no absolute local paths, machine names, or the LAN IP (`10.75.107.133`) are hard-coded in
  committed files (the mobile-testing override has it in a comment — fine, but review).
- Make sure `docker-compose.lan.yml` (binds the API to all interfaces) is clearly marked opt-in so
  nobody exposes an API by accident.

## 4. Before the first public push

- `make lint` and `make test` pass.
- README quick start works from a clean clone (`docker compose up -d`).
- A new contributor can get a dev stack up using only `.env.example` (no real secret needed to run;
  threat-intel and simulations degrade gracefully without keys).
- Remove this file's placeholders if you prefer, or keep it as contributor guidance.
