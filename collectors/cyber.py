"""
Sentinel Tour - Fase 2 & 3: Coletores de Infraestrutura Critica
Aviation (OpenSky), Maritime (VesselFinder), Tourism, Transport
"""
import feedparser
import logging
import json
import urllib.request
from datetime import datetime
from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger("collectors.cyber")

# === AVIACAO ===
AVIATION_RSS = {
    "IATA_News":     "https://www.iata.org/en/pressroom/newsroom/news-feeds/",
    "FAA_Safety":    "https://www.faa.gov/newsroom/press_releases/index.cfm/rss/",
    "ANAC_Brasil":   "https://www.gov.br/anac/pt-br/noticias/RSS",
    "FlightGlobal":  "https://www.flightglobal.com/rss/",
    "AviationWeek":  "https://aviationweek.com/rss.xml",
    "ICAO_News":     "https://www.icao.int/Newsroom/Pages/News.aspx",
}

# === MARITIMO ===
MARITIME_RSS = {
    "IMO_News":         "https://www.imo.org/en/MediaCentre/WhatsNew/Pages/default.aspx",
    "MarineLink":       "https://www.marinelink.com/rss/latest-maritime-news",
    "TradeWinds":       "https://www.tradewindsnews.com/rss",
    "LloydsList":       "https://lloydslist.maritimeintelligence.informa.com/rss",
    "MaritimeExecutive":"https://maritime-executive.com/rss",
}

# === TURISMO ===
TOURISM_RSS = {
    "UNWTO":            "https://www.unwto.org/news/rss",
    "Skift":            "https://skift.com/feed/",
    "TravelWeekly":     "https://www.travelweekly.com/RSS/News",
    "PhocusWire":       "https://www.phocuswire.com/rss",
    "TravelPulse":      "https://www.travelpulse.com/rss",
}

# === INFRAESTRUTURA CRITICA ===
INFRA_RSS = {
    "EIA_Energy":       "https://www.eia.gov/rss/press_releases.xml",
    "IEA_Energy":       "https://www.iea.org/news/feed",
    "NuclearThreat":    "https://www.nti.org/feed/",
    "CISA_ICS":         "https://www.cisa.gov/uscert/ics/alerts.xml",
    "InfrastructureUS": "https://www.dhs.gov/news/rss.xml",
}

# === GEOPOLITICA LATAM ===
LATAM_RSS = {
    "MercoPress":       "https://en.mercopress.com/rss",
    "LatinNews":        "https://www.latinnews.com/rss",
    "InSightCrime":     "https://insightcrime.org/feed/",
    "NACLA":            "https://nacla.org/rss.xml",
    "DialogoAmericas":  "https://dialogo-americas.com/feed/",
}

AVIATION_KEYWORDS = ["flight","airline","airport","aviation","aircraft","runway","atc","airspace","notam","pilot","passenger","cargo","icao","faa","anac","iata"]
MARITIME_KEYWORDS = ["ship","vessel","maritime","port","cargo","tanker","container","fleet","ais","piracy","strait","channel","coast guard","navy"]
TOURISM_KEYWORDS = ["hotel","tourism","travel","resort","booking","airbnb","expedia","tourist","destination","hospitality","gds","amadeus","sabre"]
ENERGY_KEYWORDS = ["oil","gas","energy","pipeline","nuclear","electricity","grid","power","renewable","coal","lng","opec"]

THREAT_KEYWORDS = [
    "attack","incident","disruption","threat","warning","emergency","alert","accident",
    "collision","grounding","hijack","piracy","smuggling","seizure","sanction",
    "ataque","incidente","ameaca","alerta","emergencia","acidente","pirataria","contrabando",
]

COUNTRY_MENTIONS = {
    "brazil":"BR","brasil":"BR","brasilia":"BR","rio de janeiro":"BR",
    "argentina":"AR","buenos aires":"AR","chile":"CL","colombia":"CO",
    "mexico":"MX","peru":"PE","venezuela":"VE","cuba":"CU",
    "united states":"US","usa":"US","america":"US","washington":"US",
    "russia":"RU","moscow":"RU","china":"CN","beijing":"CN",
    "ukraine":"UA","israel":"IL","iran":"IR","north korea":"KP",
    "united kingdom":"UK","britain":"UK","germany":"DE","france":"FR",
    "india":"IN","japan":"JP","south korea":"KR","australia":"AU",
    "saudi arabia":"SA","turkey":"TR","pakistan":"PK","nigeria":"NG",
    "singapore":"SG","canada":"CA","south africa":"ZA",
    "strait of hormuz":"IR","persian gulf":"SA","red sea":"SA",
    "south china sea":"CN","taiwan strait":"CN","black sea":"UA",
    "mediterranean":"IT","suez canal":"EG","panama canal":"PA",
    "gulf of mexico":"MX","caribbean":"CU",
}

def detect_country(text):
    t = text.lower()
    for mention, country in COUNTRY_MENTIONS.items():
        if mention in t:
            return country
    return "Global"

def detect_sector(text, source_type):
    t = text.lower()
    if source_type == "aviation" or any(k in t for k in AVIATION_KEYWORDS): return "Transport"
    if source_type == "maritime" or any(k in t for k in MARITIME_KEYWORDS): return "Transport"
    if source_type == "tourism"  or any(k in t for k in TOURISM_KEYWORDS):  return "Tourism"
    if source_type == "energy"   or any(k in t for k in ENERGY_KEYWORDS):   return "Energy"
    return "Government"

def calc_risk(text, sector):
    score = 4.0
    t = text.lower()
    for kw in ["attack","hijack","piracy","collision","grounding","emergency","explosion","sinking","crash"]:
        if kw in t: score += 2.5; break
    for kw in ["threat","warning","incident","disruption","alert","sanction","seizure"]:
        if kw in t: score += 1.5; break
    if sector == "Energy": score += 0.5
    if sector == "Transport": score += 0.5
    return min(10.0, round(score, 1))

def fetch_feed(name, url, source_type):
    events = []
    try:
        feed = feedparser.parse(url)
        for entry in feed.entries[:8]:
            title   = getattr(entry, "title", "") or ""
            summary = getattr(entry, "summary", "") or ""
            link    = getattr(entry, "link", "") or ""
            pub     = getattr(entry, "published", datetime.utcnow().isoformat())
            if not title: continue
            full    = f"{title} {summary[:200]}"
            sector  = detect_sector(full, source_type)
            country = detect_country(full)
            risk    = calc_risk(full, sector)
            events.append({
                "source":      name,
                "type":        source_type,
                "indicator":   link[:100] or title[:100],
                "description": title,
                "detail":      summary[:200],
                "sector":      sector,
                "risk_score":  risk,
                "timestamp":   pub,
                "country":     country,
                "apt_group":   "",
                "relevant":    any(k in full.lower() for k in THREAT_KEYWORDS),
                "raw":         {"url": link, "source_type": source_type},
            })
        logger.info(f"{name}: {len(events)} eventos")
    except Exception as e:
        logger.warning(f"{name}: {e}")
    return events

# OpenSky Network - voos em tempo real (gratuito)
def fetch_opensky_flights():
    events = []
    try:
        url = "https://opensky-network.org/api/states/all?lamin=-35&lomin=-80&lamax=35&lomax=60"
        req = urllib.request.Request(url, headers={"User-Agent":"SentinelTour/1.0"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read())
            states = data.get("states", [])
            logger.info(f"OpenSky: {len(states)} voos ativos detectados")
            # Retorna apenas resumo como evento
            if states:
                events.append({
                    "source": "OpenSky_Network",
                    "type": "aviation",
                    "indicator": f"opensky_{datetime.utcnow().strftime('%H%M')}",
                    "description": f"OpenSky: {len(states)} voos ativos monitorados em tempo real",
                    "detail": f"Cobertura: LATAM, Europa, Africa, Oriente Medio",
                    "sector": "Transport",
                    "risk_score": 4.0,
                    "timestamp": datetime.utcnow().isoformat(),
                    "country": "Global",
                    "apt_group": "",
                    "relevant": True,
                    "raw": {"flight_count": len(states)},
                })
    except Exception as e:
        logger.warning(f"OpenSky: {e}")
    return events

# GPSJam - interferencia GPS (gratuito)
def fetch_gpsjam():
    events = []
    try:
        # GPSJam disponibiliza dados publicos via API
        url = "https://gpsjam.org/api/jamming?day=today"
        req = urllib.request.Request(url, headers={"User-Agent":"SentinelTour/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())
            if data:
                events.append({
                    "source": "GPSJam",
                    "type": "gps_spoofing",
                    "indicator": "gps_interference_detected",
                    "description": "GPSJam: Interferencia GPS detectada em regioes de conflito",
                    "detail": "Monitoramento de jamming e spoofing GPS global",
                    "sector": "Transport",
                    "risk_score": 7.5,
                    "timestamp": datetime.utcnow().isoformat(),
                    "country": "Global",
                    "apt_group": "",
                    "relevant": True,
                    "raw": data if isinstance(data, dict) else {},
                })
    except Exception as e:
        logger.warning(f"GPSJam: {e}")
    return events


class CyberThreatCollector:
    """Coletor de ameacas cyber + infraestrutura critica"""

    async def collect_threats(self):
        return self._collect_sync()

    def _collect_sync(self):
        all_events = []
        sources = {}
        sources.update({k: (v, "aviation")  for k, v in AVIATION_RSS.items()})
        sources.update({k: (v, "maritime")  for k, v in MARITIME_RSS.items()})
        sources.update({k: (v, "tourism")   for k, v in TOURISM_RSS.items()})
        sources.update({k: (v, "energy")    for k, v in INFRA_RSS.items()})
        sources.update({k: (v, "geopolitics") for k, v in LATAM_RSS.items()})

        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = {executor.submit(fetch_feed, name, url, stype): name
                       for name, (url, stype) in sources.items()}
            for future in as_completed(futures, timeout=45):
                try:
                    all_events.extend(future.result(timeout=12))
                except Exception as e:
                    logger.warning(f"Fonte falhou: {e}")

        # Dados especiais
        all_events.extend(fetch_opensky_flights())
        all_events.extend(fetch_gpsjam())

        logger.info(f"CyberThreat total: {len(all_events)} eventos")
        return all_events


class TransportCollector:
    async def collect_transport_data(self):
        events = []
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {executor.submit(fetch_feed, name, url, "aviation"): name
                       for name, url in AVIATION_RSS.items()}
            futures.update({executor.submit(fetch_feed, name, url, "maritime"): name
                           for name, url in MARITIME_RSS.items()})
            for future in as_completed(futures, timeout=30):
                try: events.extend(future.result(timeout=10))
                except: pass
        events.extend(fetch_opensky_flights())
        return events


class TourismCollector:
    async def collect_tourism_intel(self):
        events = []
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {executor.submit(fetch_feed, name, url, "tourism"): name
                       for name, url in TOURISM_RSS.items()}
            futures.update({executor.submit(fetch_feed, name, url, "geopolitics"): name
                           for name, url in LATAM_RSS.items()})
            for future in as_completed(futures, timeout=30):
                try: events.extend(future.result(timeout=10))
                except: pass
        return events


if __name__ == "__main__":
    import asyncio
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")

    async def test():
        c = CyberThreatCollector()
        events = await c.collect_threats()
        from collections import Counter
        setores  = Counter(e["sector"]  for e in events)
        paises   = Counter(e["country"] for e in events)
        fontes   = Counter(e["source"]  for e in events)
        print(f"\n✅ Total: {len(events)} eventos")
        print("\n--- Setores ---")
        for s, n in setores.most_common():    print(f"  {s}: {n}")
        print("\n--- Top 10 paises ---")
        for p, n in paises.most_common(10):  print(f"  {p}: {n}")
        print("\n--- Top 10 fontes ---")
        for f, n in fontes.most_common(10):  print(f"  {f}: {n}")
        print("\n--- Exemplos ---")
        for e in events[:5]:
            print(f"[{e['source']}] [{e['sector']}] [{e['country']}] {e['description'][:70]}")

    asyncio.run(test())
