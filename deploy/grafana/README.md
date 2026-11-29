# Challenger Grafana & Prometheus Pack

Drop-in observability for Challenger XRPL validator nodes.

## 1. Prometheus Scrape Config

```yaml
scrape_configs:
  - job_name: challenger
    scrape_interval: 5s
    static_configs:
      - targets: ["127.0.0.1:5005"]
    metrics_path: /metrics
```

Load `prometheus-alerts.yml` in Prometheus `rule_files` to enable Alertmanager notifications for tip lag, wrong-ledger bursts, event-loop stalls, and history gaps.

## 2. Import Grafana Dashboard

In Grafana: **Dashboards → Import → Upload JSON file** → select `challenger-dashboard.json`.

## 3. Standalone Webhook Watchdog (No Prometheus Required)

For lightweight single-box alerting (Slack, Discord, or generic webhook):

```sh
challenger watch --rpc http://127.0.0.1:5005 --webhook https://hooks.slack.com/services/...
```
