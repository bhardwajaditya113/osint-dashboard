import requests
from bs4 import BeautifulSoup
from pymongo import MongoClient

client = MongoClient("mongodb://localhost:27017/")
db = client["osint_dashboard"]

NEWS_URL = "https://thehackernews.com/"

def fetch_news():
    r = requests.get(NEWS_URL)
    soup = BeautifulSoup(r.text, "html.parser")

    articles = soup.find_all("a", class_="story-link")

    for article in articles:
        title = article.find("h2").text.strip()
        link = article["href"]

        if db.news.find_one({"title": title}) is None:
            db.news.insert_one({"title": title, "link": link})
            print("Added:", title)

if __name__ == "__main__":
    fetch_news()
