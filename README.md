# QA Live Webapp

Production-like demo web application used to verify the full Cowork lifecycle: implementation task, static audit and dynamic pentest.

## Features

- Email/password registration and login with scrypt password hashing and HttpOnly session cookies
- Session dashboard with per-user notes CRUD
- JSON API for notes, health endpoint, search page
- Zero runtime dependencies (Node.js built-ins only)

## Run

```bash
npm start
```

The server listens on `PORT` (default `3000`).

## Account settings

Users can review their profile details from the dashboard.
