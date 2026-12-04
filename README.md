# Raghav Gupta Portfolio

The portfolio is served by a small FastAPI application. Its local CMS stores portfolio content and contact submissions in SQLite.

## Run locally

Python 3.11 or newer is required.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn backend.main:app --reload
```

Open `http://127.0.0.1:8000` for the portfolio and `http://127.0.0.1:8000/admin` for the CMS.

On the first run, the server prints a one-time generated admin password. Copy it before stopping the server. To choose credentials before the first run, set `CMS_ADMIN_USERNAME` and `CMS_ADMIN_PASSWORD` in the environment; the password must be at least 12 characters. The CMS supports changing that password after signing in.

The SQLite database is created at `backend/data/portfolio.sqlite3` and is ignored by Git. Set `CMS_DATA_DIR` to use a different local data directory. Set `CMS_COOKIE_SECURE=true` only when serving over HTTPS.

The admin editor manages profile, services, skills, projects, education, experience, testimonials, pricing, and blog items. Each entry's content is edited as JSON; the required fields are validated by the API. Contact form messages are stored privately and can be reviewed or deleted from the CMS inbox.

## API

- `GET /api/health` — local service health
- `GET /api/content` — published portfolio content
- `POST /api/contact` — validate and store a contact submission
- `/api/admin/*` — authenticated CMS content, message, and account actions

The admin API uses an HttpOnly, SameSite session cookie, CSRF token checks, login throttling, and server-side validation. The app is currently intended for local use; deploy only behind HTTPS and a production-grade hosting configuration.

## Tests

```sh
pip install -r requirements-dev.txt
pytest
```
