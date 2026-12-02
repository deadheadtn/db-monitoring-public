# Threat and Behavior Analysis on Databases (DB-Monitoring)

End-of-studies engineering project implementing a Database Activity Monitoring (DAM) platform with log/query sniffing, Elasticsearch indexing, ML-based SQL/NoSQL threat classification (Keras + TF-IDF), and a Flask monitoring dashboard.

> Full academic thesis report: [THESIS.md](THESIS.md)

## Architecture

- **[Sniffer/](Sniffer/)** — Query & audit log collectors (`sniffer.py`, `sniffer5.5.py`) streaming database events (MySQL, MongoDB, Oracle) into Elasticsearch
- **[Dashboard/](Dashboard/)** — Flask + SQLAlchemy + Argon Dashboard UI (`run.py`, `app/views.py`, `model.h5`) for threat analytics, insights, and agent management
- **[cron.py](cron.py)** & **[cron1.py](cron1.py)** — Hourly query-rate aggregation jobs for MySQL and MongoDB Elasticsearch indices
- **[captuers/](captuers/)** — Dashboard and detection screenshots

## Configuration

Copy `.env.example` to `.env` and configure your environment:

```bash
cp .env.example .env
```

- `SECRET_KEY`: Flask session secret key
- `DATABASE_URL`: SQLAlchemy database URI for dashboard users (defaults to local SQLite)
- `ELASTICSEARCH_URL`: Elasticsearch endpoint (defaults to `http://localhost:9200`)

## Running the Dashboard

```bash
cd Dashboard
pip install -r requirements.txt
FLASK_APP=run.py flask run
```

## License

[MIT](LICENSE)
