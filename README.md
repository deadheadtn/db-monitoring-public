<p align="center">
  <img src="docs/banner.jpg" alt="DB-Monitoring DAM Platform" width="100%" />
</p>

# Threat and Behavior Analysis on Databases (DB-Monitoring)

[![CI](https://github.com/deadheadtn/db-monitoring-public/actions/workflows/ci.yml/badge.svg)](https://github.com/deadheadtn/db-monitoring-public/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Flask](https://img.shields.io/badge/dashboard-Flask-lightgrey.svg)
![Elasticsearch](https://img.shields.io/badge/search-Elasticsearch-005571.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

End-of-studies engineering project implementing a **Database Activity Monitoring (DAM)** platform with multi-database audit log collectors, Elasticsearch indexing, Keras + TF-IDF SQL/NoSQL threat classification, hourly behavioral aggregation jobs, and a Flask monitoring dashboard.

> **Full Engineering Thesis:** [THESIS.md](THESIS.md)

---

## Architecture

```mermaid
flowchart LR
    DBs["MySQL · MongoDB · Oracle Logs"] --> Sniffers["Sniffer/ (sniffer.py · sniffer5.5.py)"]
    Sniffers --> ES["Elasticsearch Indices"]
    ES --> Agg["scripts/ (Hourly MySQL & MongoDB Aggregation)"]
    ES --> ML["Keras Threat Classifier (Dashboard/model.h5)"]
    Agg --> UI["Flask Argon Dashboard (Dashboard/run.py)"]
    ML --> UI
```

---

## Project Structure

```text
db-monitoring-public/
├── Sniffer/                        # Log & query collectors (MySQL, MongoDB, Oracle)
│   ├── sniffer.py
│   ├── sniffer5.5.py
│   └── compile.py / sniffer.spec
├── Dashboard/                      # Flask + SQLAlchemy + Argon Dashboard UI & Keras model
│   ├── run.py
│   ├── model.h5
│   ├── requirements.txt
│   └── app/
├── scripts/                        # Elasticsearch aggregation & utility scripts
│   ├── aggregate_mysql_queries.py
│   ├── aggregate_mongodb_queries.py
│   ├── create_mongodb_index.py
│   └── export_mysql_queries.py
├── docs/screenshots/               # Oracle audit & sniffer capture screenshots
├── .github/workflows/ci.yml        # Automated Python syntax validation
├── THESIS.md                       # Complete academic engineering thesis
├── .env.example                    # Environment configuration template
└── LICENSE
```

---

## Quick Start

### 1. Configure Environment

```bash
cp .env.example .env
```

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | *(required in prod)* | Flask session signing key |
| `DATABASE_URL` | `sqlite:///db.sqlite3` | SQLAlchemy URI for dashboard users |
| `ELASTICSEARCH_URL` | `http://localhost:9200` | Elasticsearch endpoint for sniffers & dashboard |

### 2. Run the Flask Monitoring Dashboard

```bash
cd Dashboard
pip install -r requirements.txt
FLASK_APP=run.py flask run
```

### 3. Run Sniffers & Aggregation Scripts

```bash
# Stream database audit logs to Elasticsearch
python3 Sniffer/sniffer.py

# Create Elasticsearch aggregation index or run hourly rollups
python3 scripts/create_mongodb_index.py
python3 scripts/aggregate_mysql_queries.py
python3 scripts/aggregate_mongodb_queries.py
```

---

## Audit & Sniffer Captures

### Oracle Audit Configuration (`show parameter audit;`)
![Oracle Audit Configuration](docs/screenshots/oracle-audit-config.png)

### Raw Oracle `.aud` Log Stream
![Oracle Raw Audit Log](docs/screenshots/oracle-raw-audit-log.png)

### Parsed Structured JSON Audit Events
![Parsed Sniffer Events](docs/screenshots/sniffer-parsed-events.png)

---

## License

[MIT](LICENSE)
