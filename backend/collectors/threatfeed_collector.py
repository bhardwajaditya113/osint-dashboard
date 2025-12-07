import requests
from pymongo import MongoClient

client = MongoClient("mongodb://localhost:27017/")
db = client["osint_dashboard"]

FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

def fetch_threatfeeds():
    print("Downloading threat feed...")
    data = requests.get(FEED_URL).json()

    # The JSON is a LIST, not a dictionary
    for item in data:
        ip = item.get("ip_address")

        # Skip if IP is missing
        if not ip:
            continue

        # Insert only if not already present
        if db.threatfeeds.find_one({"ip_address": ip}) is None:
            db.threatfeeds.insert_one(item)
            print("Added:", ip)
        else:
            print("Already exists:", ip)

if __name__ == "__main__":
    fetch_threatfeeds()
