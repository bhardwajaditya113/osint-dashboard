function getSummary(cve) {
    return cve.summary 
        || cve.description 
        || (Array.isArray(cve.descriptions) ? cve.descriptions[0].value : null)
        || "No description available";
}


async function load() {
    const news = await fetch("http://127.0.0.1:8000/news").then(r => r.json());
    const cves = await fetch("http://127.0.0.1:8000/cves").then(r => r.json());
    const ips  = await fetch("http://127.0.0.1:8000/threatfeeds").then(r => r.json());

    // NEWS
    document.getElementById("news").innerHTML =
        news.map(n => `<p><a href="${n.link}" target="_blank">${n.title}</a></p>`).join("");

    // CVES
    document.getElementById("cves").innerHTML =
        cves.map(c => `
            <p>
                <strong>${c.id}</strong> — ${getSummary(c)}
            </p>
        `).join("");

    // THREAT FEED
document.getElementById("ips").innerHTML =
    ips.map(i => `
        <p>
            <strong>${i.ip_address}</strong>
            | Country: ${i.country || "N/A"}
            | ASN: ${i.as_name || "N/A"} (${i.as_number || "N/A"})
            | Last Seen: ${i.last_online || "N/A"}
            | Malware: ${i.malware || "Unknown"}
        </p>
    `).join("");

}

load();
