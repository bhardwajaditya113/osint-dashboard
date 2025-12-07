import requests
from pymongo import MongoClient

client = MongoClient("mongodb://localhost:27017/")
db = client["osint_dashboard"]

# Use whatever API you are currently calling
CVE_API = "https://cve.circl.lu/api/last"   # or your current URL


def parse_simple(entry):
    """
    Old/simple CIRCL style:
    { "id": "CVE-2025-XXXX", "summary": "...", "cvss": ..., "published": ... }
    """
    return {
        "id": entry["id"],
        "summary": entry.get("summary", ""),
        "source": "simple",
    }


def parse_cve_record(entry):
    """
    Newer CVE 5.x style:
    {
      "dataType": "CVE_RECORD",
      "cveMetadata": {...},
      "containers": { "cna": { "descriptions": [...] } }
    }
    """
    meta = entry.get("cveMetadata", {})
    cna = entry.get("containers", {}).get("cna", {})

    cve_id = meta.get("cveId")
    descriptions = cna.get("descriptions", [])
    summary = ""
    if descriptions:
        # take first English description if available
        for d in descriptions:
            if d.get("lang") == "en":
                summary = d.get("value", "")
                break
        if not summary:
            summary = descriptions[0].get("value", "")

    if not cve_id:
        raise ValueError("No cveId in CVE_RECORD")

    return {
        "id": cve_id,
        "summary": summary,
        "source": "cve_record",
    }


def parse_csaf_vex(entry):
    """
    Microsoft CSAF VEX format (big 'document' + 'vulnerabilities' structure).
    We'll just take: CVE id + title.
    """
    doc = entry.get("document", {})
    vulns = entry.get("vulnerabilities", [])
    if not vulns:
        raise ValueError("No vulnerabilities in CSAF document")

    cve_id = vulns[0].get("cve")
    title = doc.get("title", "")

    if not cve_id:
        raise ValueError("No CVE in CSAF document")

    return {
        "id": cve_id,
        "summary": title,
        "source": "csaf_vex",
    }


def fetch_cves():
    resp = requests.get(CVE_API)
    resp.raise_for_status()
    data = resp.json()

    # Some APIs return a dict with a list inside; some return a list directly
    if isinstance(data, dict):
        items = data.get("vulnerabilities") or data.get("cves") or data.get("results") or []
    else:
        items = data

    for entry in items:
        try:
            if isinstance(entry, dict) and "id" in entry and "summary" in entry:
                parsed = parse_simple(entry)

            elif isinstance(entry, dict) and entry.get("dataType") == "CVE_RECORD":
                parsed = parse_cve_record(entry)

            elif isinstance(entry, dict) and "document" in entry and "vulnerabilities" in entry:
                # Microsoft CSAF VEX
                parsed = parse_csaf_vex(entry)

            else:
                # Unknown format -> skip quietly or log short
                print("Skipping unknown CVE format")
                continue

            if db.cves.find_one({"id": parsed["id"]}) is None:
                db.cves.insert_one(parsed)
                print("Added CVE:", parsed["id"], f"(source={parsed['source']})")

        except Exception as e:
            # Less noisy error
            print("Skipping CVE entry due to parse error:", str(e))


if __name__ == "__main__":
    fetch_cves()
