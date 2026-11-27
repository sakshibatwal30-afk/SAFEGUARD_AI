
import os

PROJECT_NAME = "SAFEGUARD AI"
PROJECT_TAGLINE = "AI-Based Digital Privacy & Scam Prevention System"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATABASE_DIR = os.path.join(BASE_DIR, "database")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
MODELS_DIR = os.path.join(BASE_DIR, "models")
ASSETS_DIR = os.path.join(BASE_DIR, "assets")

DATABASE_PATH = os.path.join(DATABASE_DIR, "safeguard.db")

os.makedirs(DATABASE_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(MODELS_DIR, exist_ok=True)
os.makedirs(ASSETS_DIR, exist_ok=True)

LOW_RISK_MAX = 30
MEDIUM_RISK_MAX = 60
HIGH_RISK_MAX = 100

APP_VERSION = "1.0.0"
