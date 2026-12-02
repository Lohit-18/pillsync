# Running PillSync — step by step (Windows)

This folder is ready to run: `.env` and `secrets/` already hold freshly generated passwords and keys for **this machine only**. Never commit or share them.

## What you need

| Requirement | Notes |
|---|---|
| Docker Desktop | Running (whale icon steady in the tray). Give it at least 4 GB RAM (Settings → Resources). |
| ~8 GB free disk | Images (~3 GB) + AI models downloaded on first start (~500 MB). |
| An authenticator app | Google Authenticator, Microsoft Authenticator, 1Password… — needed for staff logins. |

---

## Step 1 — Open PowerShell in this folder

In File Explorer, open the `pillsync` folder, click the address bar, type `powershell`, press Enter. Check you are in the right place (you should see `docker-compose.yml`):

```powershell
Get-ChildItem docker-compose.yml
```

## Step 2 — Build and start everything

```powershell
docker compose up -d --build
```

The first run takes **10–20 minutes** (it builds images and downloads the embedding/reranking models). Later starts take seconds. This starts six services: `postgres`, `redis`, `migrate` (one-off: creates tables and demo data), `api`, `worker` (missed-dose alerts) and `frontend`.

Watch progress until `migrate` has exited and `api` is running:

```powershell
docker compose ps -a
```

`migrate` should show **Exited (0)**; `api`, `worker`, `frontend`, `postgres`, `redis` should show **Up**.

## Step 3 — Get your demo passwords (shown once)

**This copy is already set up:** the database was seeded once and the passwords are saved in `DEMO_CREDENTIALS.txt` in this folder — open that file and skip to Step 4. On a fresh setup (or after a reset), read them from the seed log instead:

```powershell
docker compose logs migrate
```

Look for the block **“PillSync demo credentials”**. Copy all 8 lines into a password manager now — they are printed only on the first seed.

| Account | Role |
|---|---|
| `patient.demo@pillsync.example` | Patient (has meds, allergies, and shares access with the three staff below) |
| `patient2.demo@pillsync.example` | Second patient (shares nothing — useful to see access being denied) |
| `caregiver.demo@pillsync.example` | Caregiver |
| `clinician.demo@pillsync.example` | Clinician |
| `pharmacist.demo@pillsync.example`, `pharmacist2.demo@pillsync.example` | Pharmacists (two, for the four-eyes approval rule) |
| `admin.demo@pillsync.example` | Super admin (sees no health data) |
| `auditor.demo@pillsync.example` | Compliance auditor |

## Step 4 — Open the app

Go to **http://localhost:5173** in your browser.

## Step 5 — Try it as the patient

1. Sign in as `patient.demo@pillsync.example`.
2. **Today** — upcoming doses (Metformin, Warfarin). Click **Taken**.
3. **Assistant** — ask *“Can I take aspirin with my warfarin?”*. A red **Major interaction** banner appears first (from the deterministic rules engine), then a cited answer, a clinician-review card and a disclaimer. The very first question takes about a minute (a model is downloaded once); later ones take a few seconds.
4. **Sharing & privacy** — generate a one-time code for a caregiver, see who has access, revoke, download your data. (Leave **Erase my data** alone unless you want to delete this demo patient permanently.)
5. Click **Sign out**.

## Step 6 — Try it as a staff member (two-factor setup)

1. Sign in as `clinician.demo@pillsync.example`.
2. You are asked to set up two-factor authentication. In your authenticator app choose **Add account → Enter a setup key**, paste the key shown, select time-based.
3. **Save the 8 recovery codes**, click **I have saved my codes**, type the 6-digit code from the app.
4. You now see the demo patient. Try a prescription (e.g. generic `simvastatin`).
5. Try **Break-glass access**: copy the patient ID from the left-hand list, paste it into the dialog, write a justification of at least 30 characters, tick the confirmation and submit. You get 30 minutes of read-only emergency data, and the patient, their caregiver and the auditor are alerted (sign in as the auditor afterwards to review it).

Repeat for the pharmacist (verification queue, knowledge-base approvals), admin (masked user list, metrics) and auditor (break-glass reviews, **Chain verification**).

## Step 7 — (Optional) Turn on real AI answers with Claude

Out of the box the assistant uses an offline, citation-only answerer. To use Claude:

1. Open `.env` in Notepad:
   ```powershell
   notepad .env
   ```
2. Set `ANTHROPIC_API_KEY=` to your key and change `LLM_BACKEND=extractive` to `LLM_BACKEND=anthropic`. Save.
3. Restart the API:
   ```powershell
   docker compose up -d api
   ```

Prompts are scrubbed of phone numbers, Aadhaar/SSN and addresses before leaving your machine, but do not send real patient data to any external AI service without the proper agreements.

---

## Everyday commands

Stop (keeps your data):
```powershell
docker compose stop
```

Start again:
```powershell
docker compose start
```

See API logs live (Ctrl+C to quit):
```powershell
docker compose logs -f api
```

Rebuild after changing code:
```powershell
docker compose up -d --build
```

**Reset everything** — deletes all data, including demo accounts; a new set of passwords is printed by Step 3 afterwards:
```powershell
docker compose down -v
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `failed to connect to the docker API` | Docker Desktop is not running. Start it and wait for the whale icon to stop animating. |
| `migrate` shows **Exited (1)** | `docker compose logs migrate` shows why. Most often the first model download timed out — run `docker compose up -d` again. |
| Browser shows **502 Bad Gateway** | The API is still starting (loading models). Wait 30 s and refresh; check `docker compose logs api`. |
| Login says “invalid credentials” | Use the passwords from Step 3. After 5 wrong tries the account locks (1 min, then 2, 4, 8…). |
| Logged out every few minutes | Expected only if the browser blocks cookies for localhost; allow cookies for `localhost`. |
| Port 5173/8000/5432/6379 already in use | Stop the other program, or change the left-hand port in `docker-compose.yml`. |
| Lost the demo passwords | Run the reset command above, then Step 2 and Step 3 again. |

## Running the security test suite (developers)

Needs Python 3.12+ and the backend requirements installed locally (`pip install -r backend/requirements.txt`), plus a separate `pillsync_test` database — see the **Security test suite** section of [README.md](README.md). Never point the tests at the real database: they drop and rebuild the schema.

## Setting up on a new machine

`.env` and `secrets/` are machine-specific and git-ignored. On a fresh copy:

```powershell
Copy-Item .env.example .env
```
```powershell
cd backend; python -m scripts.gen_secrets ..\secrets; cd ..
```

Paste the two printed `*_B64` lines into `.env`, replace every `change-me-*` value with a long random string (keep the matching passwords inside the three `*_DATABASE_URL` lines and `REDIS_URL` in sync), set `COOKIE_SECURE=false` for plain-http localhost, then continue from Step 2.
