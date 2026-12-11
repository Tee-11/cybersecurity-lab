# Cybersecurity Lab

A beginner-friendly Flask dashboard for learning defensive security on devices and websites you own or are explicitly authorized to assess.

## Features

- Private inventory for your own phones, computers, tablets, and routers.
- Basic HTTP security-header review for a public website you own or have permission to test.
- SQLite history of checks.
- Simple dashboard designed for beginners.

## Important boundaries

This project does **not** break into devices, capture passwords, identify strangers, bypass privacy settings, or scan networks belonging to other people. The device inventory is manually maintained; it does not secretly discover nearby phones. The website checker makes one ordinary HTTP GET request and reviews response headers only. Use it only with permission.

## Run locally

Python 3.10 or newer is recommended.

```bash
python -m venv .venv
```

Activate it:

- Linux/macOS: `source .venv/bin/activate`
- Windows: `.venv\\Scripts\\activate`

Install dependencies and start:

```bash
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser.

## Before deployment

Set a strong random `SECRET_KEY` environment variable. Turn off Flask debug mode in production and use HTTPS. The development server is for local learning only.
