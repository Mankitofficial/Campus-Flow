# CampusFlow · Team Genisis
Institution-scoped Smart Queue hackathon edition. Independent pilot; not an official university service.

## Windows quick start
1. Stop old server (Ctrl+C). Keep the old smart-queue folder as a backup outside the Git repository.
2. Extract this ZIP into the repository's smart-queue folder. Ensure app.py and static/ are directly inside it.
3. In VS Code PowerShell: `cd D:\CAMPUSFLOW\Campus-Flow\smart-queue` then `python app.py serve`.
4. Open http://127.0.0.1:8000/ and choose Institution signup. No CLI admin creation needed.
5. Register an institution, create a department, create a counter, issue a counter operator account. Open student access in a private window and counter login in a separate browser. Generate, call and complete a token.

The new database is data/campusflow_v2.sqlite3. Previous database is not migrated. Keep it private. New signup creates a fresh workspace. Deletion is limited to unused records; archive records with history. Department prefixes are reserved while archived. Tokens use anonymous browser sessions and private tracking links; no identity verification. Wait estimates use configured service time until at least five completed services are available, then recent averages. No trained ML model. Browser polls every three seconds while visible.

## GitHub
From repository root: git status; git add smart-queue; git diff --cached --name-only; inspect files, ensure no database or credentials, then git commit -m "CampusFlow institution Smart Queue"; git push -u origin feature/smart-queue. GitHub Pages cannot run Python.

## Hosting (Linux WSGI)
Install requirements.txt. Set CAMPUSFLOW_DB to an absolute path on persistent storage, CAMPUSFLOW_SECURE_COOKIE=1 behind HTTPS. Start `gunicorn --workers 1 --threads 4 --bind 0.0.0.0:$PORT app:application` from smart-queue. Do not use ephemeral storage for real data. Hosting account, persistent disk, HTTPS and institutional approval are required. Public self-signup is unverified; restrict registration and review security, privacy, retention, abuse prevention, backups, and load before official use. No email verification or password recovery. Local server is not production grade. Avoid real student information during the hackathon.

## Tests
`python test_flow.py` uses a temporary database, tests signup, roles, queue lifecycle, duplicate booking, archive/delete and tenant isolation.
