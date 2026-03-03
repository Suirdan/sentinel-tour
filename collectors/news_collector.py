"""
Sentinel Tour - Coletor Global de Noticias com feedparser
"""
import feedparser
import logging
import threading
from datetime import datetime
from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError

logger = logging.getLogger("collectors.news")

COUNTRY_MENTIONS = {
    "united states":"US","usa":"US","america":"US","washington":"US","pentagon":"US","white house":"US",
    "russia":"RU","moscow":"RU","kremlin":"RU","russian":"RU","putin":"RU",
    "china":"CN","beijing":"CN","chinese":"CN","shanghai":"CN","xi jinping":"CN",
    "ukraine":"UA","kyiv":"UA","ukrainian":"UA","zelensky":"UA",
    "israel":"IL","tel aviv":"IL","israeli":"IL","hamas":"IL","hezbollah":"IL","gaza":"IL","netanyahu":"IL",
    "iran":"IR","tehran":"IR","iranian":"IR",
    "north korea":"KP","pyongyang":"KP","kim jong":"KP",
    "united kingdom":"UK","britain":"UK","london":"UK","british":"UK",
    "germany":"DE","berlin":"DE","german":"DE",
    "france":"FR","paris":"FR","french":"FR","macron":"FR",
    "brazil":"BR","brasilia":"BR","sao paulo":"BR","brazilian":"BR","brasil":"BR","lula":"BR",
    "argentina":"AR","buenos aires":"AR","milei":"AR",
    "mexico":"MX","mexican":"MX","ciudad de mexico":"MX",
    "colombia":"CO","bogota":"CO",
    "chile":"CL","santiago":"CL",
    "india":"IN","new delhi":"IN","mumbai":"IN","indian":"IN","modi":"IN",
    "japan":"JP","tokyo":"JP","japanese":"JP",
    "south korea":"KR","seoul":"KR","korean":"KR",
    "saudi arabia":"SA","riyadh":"SA",
    "turkey":"TR","ankara":"TR","turkish":"TR","erdogan":"TR",
    "pakistan":"PK","islamabad":"PK",
    "australia":"AU","sydney":"AU","canberra":"AU",
    "canada":"CA","ottawa":"CA","toronto":"CA",
    "singapore":"SG",
    "nigeria":"NG","lagos":"NG",
    "egypt":"EG","cairo":"EG",
    "south africa":"ZA","johannesburg":"ZA",
    "taiwan":"TW","taipei":"TW",
    "syria":"SY","damascus":"SY",
    "lebanon":"IL","beirut":"IL",
    "venezuela":"VE","caracas":"VE","maduro":"VE",
    "cuba":"CU","havana":"CU",
    "peru":"PE","lima":"PE",
    "nato":"UK","european union":"DE","europe":"DE",
    "hamas":"IL","hezbollah":"IL","taliban":"AF","isis":"IQ","al qaeda":"AF",
}

KEYWORD_SECTOR_MAP = {
    "cyber":"Tech","hack":"Tech","malware":"Tech","ransomware":"Tech","breach":"Tech",
    "vulnerability":"Tech","exploit":"Tech","phishing":"Tech","ddos":"Tech","botnet":"Tech",
    "aviation":"Transport","airline":"Transport","airport":"Transport","flight":"Transport",
    "maritime":"Transport","ship":"Transport","port":"Transport","vessel":"Transport",
    "hotel":"Tourism","tourism":"Tourism","travel":"Tourism","resort":"Tourism",
    "bank":"Finance","finance":"Finance","economic":"Finance","market":"Finance",
    "imf":"Finance","gdp":"Finance","inflation":"Finance","recession":"Finance",
    "military":"Government","nato":"Government","election":"Government",
    "sanctions":"Government","diplomacy":"Government","war":"Government",
    "conflict":"Government","coup":"Government","president":"Government",
    "energy":"Energy","oil":"Energy","gas":"Energy","nuclear":"Energy",
    "pipeline":"Energy","electricity":"Energy","grid":"Energy",
}

THREAT_KEYWORDS = [
    "attack","threat","warning","crisis","conflict","war","sanctions","hack","cyber","breach",
    "espionage","terrorism","missile","nuclear","coup","instability","embargo","sabotage",
    "explosion","shooting","strike","invasion","occupation","assassination","hostage",
    "ataque","ameaca","crise","conflito","guerra","sancao","terrorismo","golpe","invasao",
]

RSS_SOURCES = {
    "BBC_World":         "http://feeds.bbci.co.uk/news/world/rss.xml",
    "BBC_Tech":          "http://feeds.bbci.co.uk/news/technology/rss.xml",
    "BBC_Business":      "http://feeds.bbci.co.uk/news/business/rss.xml",
    "AlJazeera":         "https://www.aljazeera.com/xml/rss/all.xml",
    "DeutscheWelle":     "https://rss.dw.com/rdf/rss-en-all",
    "TheGuardian_World": "https://www.theguardian.com/world/rss",
    "TheGuardian_Tech":  "https://www.theguardian.com/technology/rss",
    "SCMP":              "https://www.scmp.com/rss/91/feed",
    "NikkeiAsia":        "https://asia.nikkei.com/rss/feed/nar",
    "ArabNews":          "https://www.arabnews.com/rss.xml",
    "TimesOfIndia":      "https://timesofindia.indiatimes.com/rssfeeds/296589292.cms",
    "JerusalemPost":     "https://www.jpost.com/Rss/RssFeedsHeadlines.aspx",
    "AgenciaBrasil":     "https://agenciabrasil.ebc.com.br/rss/ultimasnoticias/feed.xml",
    "AgenciaBrasil_Int": "https://agenciabrasil.ebc.com.br/rss/internacional/feed.xml",
    "Estadao":           "https://www.estadao.com.br/rss/ultimas.xml",
    "ValorEconomico":    "https://valor.globo.com/rss/ultimas-noticias/feed.xml",
    "LaNacion":          "https://www.lanacion.com.ar/arc/outboundfeeds/rss/",
    "Clarin":            "https://www.clarin.com/rss/lo-ultimo/",
    "LaTercera":         "https://www.latercera.com/feed/",
    "ElTiempo":          "https://www.eltiempo.com/rss/politica.xml",
    "ElUniversal":       "https://www.eluniversal.com.mx/rss.xml",
    "Politico":          "https://www.politico.com/rss/politicopicks.xml",
    "TheHill":           "https://thehill.com/feed/",
    "NationalPost":      "https://nationalpost.com/feed/",
    "GlobeAndMail":      "https://www.theglobeandmail.com/arc/outboundfeeds/rss/category/world/",
    "CFR":               "https://www.cfr.org/rss.xml",
    "AtlanticCouncil":   "https://www.atlanticcouncil.org/feed/",
    "ICG":               "https://www.crisisgroup.org/rss.xml",
    "ChathamHouse":      "https://www.chathamhouse.org/rss.xml",
    "UN_News":           "https://news.un.org/feed/subscribe/en/news/all/rss.xml",
    "CISA_Alerts":       "https://www.cisa.gov/uscert/ncas/alerts.xml",
    "CISA_News":         "https://www.cisa.gov/news.xml",
    "KrebsOnSecurity":   "https://krebsonsecurity.com/feed/",
    "BleepingComputer":  "https://www.bleepingcomputer.com/feed/",
    "TheHackerNews":     "https://feeds.feedburner.com/TheHackersNews",
    "DarkReading":       "https://www.darkreading.com/rss.xml",
    "SecurityWeek":      "https://feeds.feedburner.com/Securityweek",
    "Threatpost":        "https://threatpost.com/feed/",
    "EIA":               "https://www.eia.gov/rss/press_releases.xml",
    "CERTBR":            "https://www.cert.br/feeds/rss-alertas.xml",
}

def detect_country(text: str) -> str:
    t = text.lower()
    for mention, country in COUNTRY_MENTIONS.items():
        if mention in t:
            return country
    return "Global"

def detect_sector(text: str) -> str:
    t = text.lower()
    for kw, sector in KEYWORD_SECTOR_MAP.items():
        if kw in t:
            return sector
    return "Government"

def calc_risk(text: str, is_cyber: bool) -> float:
    score = 4.0
    t = text.lower()
    for kw in ["attack","breach","hack","ransomware","war","missile","nuclear","terrorism","invasion","explosion","assassination"]:
        if kw in t: score += 2.0; break
    for kw in ["threat","warning","sanctions","crisis","conflict","espionage","embargo"]:
        if kw in t: score += 1.0; break
    if is_cyber: score += 1.5
    return min(10.0, round(score, 1))

def fetch_one(name: str, url: str) -> List[Dict]:
    events = []
    try:
        is_cyber = any(k in name.lower() for k in ["cert","cisa","hack","security","dark","bleed","threat","krebs"])
        feed = feedparser.parse(url)
        for entry in feed.entries[:10]:
            title = getattr(entry, "title", "") or ""
            summary = getattr(entry, "summary", "") or ""
            link = getattr(entry, "link", "") or ""
            published = getattr(entry, "published", datetime.utcnow().isoformat())
            if not title:
                continue
            full = f"{title} {summary[:200]}"
            events.append({
                "source": name,
                "type": "vulnerability" if is_cyber else "news",
                "indicator": link[:100] or title[:100],
                "description": title,
                "detail": summary[:200],
                "sector": detect_sector(full),
                "risk_score": calc_risk(full, is_cyber),
                "timestamp": published,
                "country": detect_country(full),
                "apt_group": "",
                "relevant": any(kw in full.lower() for kw in THREAT_KEYWORDS),
                "raw": {"url": link},
            })
        logger.info(f"{name}: {len(events)} artigos")
    except Exception as e:
        logger.warning(f"{name}: {e}")
    return events


class NewsCollector:
    async def collect_all_news(self) -> List[Dict[str, Any]]:
        all_events = []
        # Usa ThreadPoolExecutor para rodar feedparser em paralelo
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(fetch_one, name, url): name for name, url in RSS_SOURCES.items()}
            for future in as_completed(futures, timeout=60):
                try:
                    result = future.result(timeout=15)
                    all_events.extend(result)
                except Exception as e:
                    logger.warning(f"Fonte falhou: {e}")

        logger.info(f"News total: {len(all_events)} artigos de {len(set(e['source'] for e in all_events))} fontes")
        return all_events


if __name__ == "__main__":
    import asyncio
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")

    async def test():
        c = NewsCollector()
        events = await c.collect_all_news()
        from collections import Counter
        paises = Counter(e["country"] for e in events)
        fontes = Counter(e["source"] for e in events)
        print(f"\n✅ Total: {len(events)} artigos")
        print("\n--- Top 15 paises ---")
        for p, n in paises.most_common(15):
            print(f"  {p}: {n}")
        print("\n--- Top 10 fontes ---")
        for f, n in fontes.most_common(10):
            print(f"  {f}: {n}")
        print("\n--- Exemplos ---")
        for e in events[:5]:
            print(f"[{e['source']}] [{e['country']}] {e['description'][:70]}")

    asyncio.run(test())
