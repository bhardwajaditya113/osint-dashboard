from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pymongo import MongoClient

app = FastAPI()

# For now, allow everything (for development only)
origins = ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,        # or ["http://127.0.0.1:5500"] if you serve frontend via http.server
    allow_credentials=False,      # keep False if using "*"
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---- Database setup ----
client = MongoClient("mongodb://localhost:27017/")
db = client["osint_dashboard"]

# ---- API endpoints ----
@app.get("/")
def home():
    return {"status": "OSINT Dashboard Running"}

@app.get("/news")
def get_news():
    return list(db.news.find({}, {"_id": 0}))

@app.get("/cves")
def get_cves():
    return list(db.cves.find({}, {"_id": 0}))

@app.get("/threatfeeds")
def get_threatfeeds():
    return list(db.threatfeeds.find({}, {"_id": 0}))
