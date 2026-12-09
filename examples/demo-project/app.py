"""Minimal Flask app pinned to old dependency versions, used as a scan target."""
import requests
import yaml
from flask import Flask, render_template_string

app = Flask(__name__)


@app.route("/")
def index():
    config = yaml.safe_load("greeting: Hello from the demo project")
    return render_template_string("<h1>{{ greeting }}</h1>", **config)


@app.route("/status")
def status():
    return {"python_org": requests.get("https://www.python.org", timeout=5).status_code}
