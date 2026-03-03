"""
Sentinel Tour - Fase 4: IA Preditiva e Risk Scoring Avancado
Admiralty Model + STRIDE + Kill Chain + APT Detection + Trend Analysis
"""
import logging
import re
from datetime import datetime, timedelta
from typing import List, Dict, Any
from collections import Counter, defaultdict

logger = logging.getLogger("processor.risk")

# === ADMIRALTY MODEL (NATO) ===
# Confiabilidade da fonte (A-F) x Credibilidade da info (1-6)
SOURCE_RELIABILITY = {
    "AlienVault_OTX":    "A",  # Completamente confiavel
    "CISA_KEV":          "A",
    "CISA_Alerts":       "A",
    "CISA_News":         "A",
    "US_CERT":           "A",
    "MITRE_ATTACK":      "A",
    "CERTBR":            "B",  # Normalmente confiavel
    "OpenSky_Network":   "B",
    "GPSJam":            "B",
    "BBC_World":         "B",
    "Reuters_Top":       "B",
    "AlJazeera":         "C",  # Razoavelmente confiavel
    "TheGuardian_World": "C",
    "AgenciaBrasil":     "C",
    "Estadao":           "C",
    "KrebsOnSecurity":   "B",
    "BleepingComputer":  "B",
    "TheHackerNews":     "C",
    "DarkReading":       "C",
    "SecurityWeek":      "C",
    "CFR":               "B",
    "AtlanticCouncil":   "C",
    "ICG":               "B",
    "UN_News":           "B",
}

ADMIRALTY_WEIGHT = {"A": 1.0, "B": 0.85, "C": 0.70, "D": 0.55, "E": 0.40, "F": 0.25}

# === APT GROUPS ===
APT_PROFILES = {
    "APT28":    {"country":"RU","aliases":["Fancy Bear","Sofacy"],"sectors":["Government","Finance"],"ttps":["T1566","T1078"],"risk_multiplier":1.4},
    "APT29":    {"country":"RU","aliases":["Cozy Bear","Midnight Blizzard"],"sectors":["Government","Tech"],"ttps":["T1566","T1195"],"risk_multiplier":1.45},
    "APT41":    {"country":"CN","aliases":["Double Dragon","Winnti"],"sectors":["Tech","Finance"],"ttps":["T1190","T1133"],"risk_multiplier":1.5},
    "APT10":    {"country":"CN","aliases":["Stone Panda","MenuPass"],"sectors":["Tech","Government"],"ttps":["T1078","T1059"],"risk_multiplier":1.4},
    "Lazarus":  {"country":"KP","aliases":["Hidden Cobra","Zinc"],"sectors":["Finance","Tech"],"ttps":["T1566","T1486"],"risk_multiplier":1.55},
    "Sandworm": {"country":"RU","aliases":["Voodoo Bear","TeleBots"],"sectors":["Energy","Government"],"ttps":["T1486","T1561"],"risk_multiplier":1.6},
    "APT34":    {"country":"IR","aliases":["OilRig","Helix Kitten"],"sectors":["Energy","Government"],"ttps":["T1566","T1059"],"risk_multiplier":1.35},
    "APT33":    {"country":"IR","aliases":["Elfin","Refined Kitten"],"sectors":["Energy","Aviation"],"ttps":["T1566","T1078"],"risk_multiplier":1.35},
    "FIN7":     {"country":"RU","aliases":["Carbanak","Navigator Group"],"sectors":["Finance","Tourism"],"ttps":["T1566","T1055"],"risk_multiplier":1.4},
    "REvil":    {"country":"RU","aliases":["Sodinokibi"],"sectors":["Finance","Tech"],"ttps":["T1486","T1490"],"risk_multiplier":1.5},
}

# === KILL CHAIN PHASES ===
KILL_CHAIN_KEYWORDS = {
    "Recon":          ["reconnaissance","scanning","enumeration","osint","footprint","recon"],
    "Weaponization":  ["exploit","payload","malware","tool","kit","dropper","packer"],
    "Delivery":       ["phishing","spear","email","usb","watering hole","supply chain"],
    "Exploitation":   ["vulnerability","cve","exploit","injection","overflow","rce","lfi","sqli"],
    "Installation":   ["backdoor","trojan","rootkit","persistence","registry","startup","cron"],
    "C2":             ["command","control","beacon","c2","c&c","rat","botnet","callback"],
    "Actions":        ["exfiltration","ransomware","destruction","impact","lateral","privilege"],
}

# === STRIDE MODEL ===
STRIDE_KEYWORDS = {
    "Spoofing":         ["spoof","impersonate","fake","phish","identity","credential"],
    "Tampering":        ["tamper","modify","alter","corrupt","inject","manipulate"],
    "Repudiation":      ["log","audit","trace","evidence","deniability"],
    "InfoDisclosure":   ["leak","expose","breach","data","exfil","dump","disclosure"],
    "Denial":           ["ddos","dos","flood","disrupt","crash","unavailable","outage"],
    "ElevPrivilege":    ["privilege","escalation","root","admin","sudo","bypass","lateral"],
}

# === SECTOR RISK WEIGHTS ===
SECTOR_WEIGHT = {
    "Government": 1.3,
    "Energy":     1.35,
    "Finance":    1.25,
    "Transport":  1.2,
    "Tech":       1.1,
    "Tourism":    1.0,
}

# === GEOPOLITICAL RISK ZONES ===
GEO_RISK = {
    "RU": 9.0, "KP": 9.5, "IR": 8.5, "CN": 7.5,
    "UA": 9.0, "IL": 8.5, "SY": 8.0, "IQ": 7.5,
    "AF": 8.0, "PK": 7.0, "YE": 8.0, "LY": 7.5,
    "VE": 6.5, "CU": 6.0, "BY": 7.0, "SD": 7.5,
    "US": 5.0, "UK": 4.5, "DE": 4.0, "FR": 4.5,
    "BR": 5.5, "MX": 6.0, "CO": 6.5, "AR": 5.0,
    "IN": 5.5, "JP": 4.0, "KR": 5.5, "AU": 3.5,
    "SG": 4.0, "SA": 6.0, "TR": 6.5, "NG": 7.0,
    "ZA": 5.5, "EG": 6.5, "Global": 5.0,
}

def detect_kill_chain(text: str) -> List[str]:
    t = text.lower()
    phases = []
    for phase, keywords in KILL_CHAIN_KEYWORDS.items():
        if any(k in t for k in keywords):
            phases.append(phase)
    return phases

def detect_stride(text: str) -> List[str]:
    t = text.lower()
    categories = []
    for cat, keywords in STRIDE_KEYWORDS.items():
        if any(k in t for k in keywords):
            categories.append(cat)
    return categories

def detect_apt(text: str, country: str) -> str:
    t = text.lower()
    for apt_name, profile in APT_PROFILES.items():
        if apt_name.lower() in t:
            return apt_name
        for alias in profile["aliases"]:
            if alias.lower() in t:
                return apt_name
        if profile["country"] == country:
            for ttp in profile["ttps"]:
                if ttp.lower() in t:
                    return apt_name
    return ""

def admiralty_score(source: str, base_risk: float) -> float:
    reliability = SOURCE_RELIABILITY.get(source, "D")
    weight = ADMIRALTY_WEIGHT.get(reliability, 0.55)
    return round(min(10.0, base_risk * weight + base_risk * (1 - weight) * 0.5), 1)

def calc_final_risk(event: Dict) -> float:
    base = event.get("risk_score", 5.0)
    country = event.get("country", "Global")
    sector = event.get("sector", "Tech")
    source = event.get("source", "")
    apt = event.get("apt_group", "")

    # Admiralty model
    score = admiralty_score(source, base)

    # Geo risk
    geo = GEO_RISK.get(country, 5.0)
    score = score * 0.7 + geo * 0.3

    # Sector weight
    weight = SECTOR_WEIGHT.get(sector, 1.0)
    score = score * weight

    # APT bonus
    if apt and apt in APT_PROFILES:
        score *= APT_PROFILES[apt]["risk_multiplier"]

    return round(min(10.0, score), 1)


class RiskScorer:
    async def score_batch(self, events: List[Dict]) -> List[Dict]:
        enriched = []
        for e in events:
            full_text = f"{e.get('description','')} {e.get('detail','')}"

            # Enrich with intelligence
            kill_chain = detect_kill_chain(full_text)
            stride     = detect_stride(full_text)
            apt        = e.get("apt_group") or detect_apt(full_text, e.get("country",""))
            final_risk = calc_final_risk({**e, "apt_group": apt})

            enriched.append({
                **e,
                "apt_group":   apt,
                "kill_chain":  kill_chain,
                "stride":      stride,
                "risk_score":  final_risk,
                "admiralty":   SOURCE_RELIABILITY.get(e.get("source",""), "D"),
                "geo_risk":    GEO_RISK.get(e.get("country","Global"), 5.0),
            })

        enriched.sort(key=lambda x: x["risk_score"], reverse=True)
        logger.info(f"Risk scoring: {len(enriched)} eventos processados")
        return enriched


class TrendAnalyzer:
    """Analise de tendencias e forecast de risco"""

    def analyze(self, events: List[Dict]) -> Dict:
        if not events:
            return {}

        sector_risk = defaultdict(list)
        country_risk = defaultdict(list)
        source_count = Counter()
        apt_count = Counter()
        type_count = Counter()

        for e in events:
            sector_risk[e.get("sector","Tech")].append(e.get("risk_score",5))
            country_risk[e.get("country","Global")].append(e.get("risk_score",5))
            source_count[e.get("source","")] += 1
            if e.get("apt_group"):
                apt_count[e["apt_group"]] += 1
            type_count[e.get("type","news")] += 1

        # Calcula medias
        sector_avg  = {s: round(sum(v)/len(v), 1) for s, v in sector_risk.items()}
        country_avg = {c: round(sum(v)/len(v), 1) for c, v in country_risk.items()}

        # Top ameacas
        top_countries = sorted(country_avg.items(), key=lambda x: x[1], reverse=True)[:10]
        top_sectors   = sorted(sector_avg.items(),  key=lambda x: x[1], reverse=True)

        # Risk level global
        all_risks = [e.get("risk_score",5) for e in events]
        global_risk = round(sum(all_risks)/len(all_risks), 1) if all_risks else 5.0
        critical_count = sum(1 for r in all_risks if r >= 9)
        high_count = sum(1 for r in all_risks if r >= 7)

        return {
            "global_risk":     global_risk,
            "critical_count":  critical_count,
            "high_count":      high_count,
            "total_events":    len(events),
            "top_countries":   top_countries,
            "top_sectors":     top_sectors,
            "apt_activity":    apt_count.most_common(5),
            "source_diversity":len(source_count),
            "threat_types":    type_count.most_common(5),
            "timestamp":       datetime.utcnow().isoformat(),
        }


class APTDetector:
    async def detect_batch(self, events: List[Dict]) -> List[Dict]:
        for e in events:
            if not e.get("apt_group"):
                full = f"{e.get('description','')} {e.get('detail','')}"
                e["apt_group"] = detect_apt(full, e.get("country",""))
        return events


class IOCExtractor:
    IP_RE     = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    DOMAIN_RE = re.compile(r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b')
    MD5_RE    = re.compile(r'\b[a-fA-F0-9]{32}\b')
    SHA256_RE = re.compile(r'\b[a-fA-F0-9]{64}\b')
    CVE_RE    = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)
    URL_RE    = re.compile(r'https?://[^\s<>"]+')

    async def extract_batch(self, events: List[Dict]) -> List[Dict]:
        for e in events:
            text = f"{e.get('description','')} {e.get('detail','')}"
            iocs = {
                "ips":     self.IP_RE.findall(text),
                "domains": self.DOMAIN_RE.findall(text)[:5],
                "md5s":    self.MD5_RE.findall(text),
                "sha256s": self.SHA256_RE.findall(text),
                "cves":    self.CVE_RE.findall(text),
                "urls":    self.URL_RE.findall(text)[:3],
            }
            e["iocs"] = {k: v for k, v in iocs.items() if v}
            if iocs["cves"]:
                e["indicator"] = iocs["cves"][0]
        return events


if __name__ == "__main__":
    import asyncio
    logging.basicConfig(level=logging.INFO)

    async def test():
        sample_events = [
            {"source":"CISA_KEV","type":"vulnerability","description":"Cisco IOS XE Web UI Privilege Escalation Vulnerability","country":"US","sector":"Tech","risk_score":8.5,"apt_group":"","detail":"CVE-2023-20198 actively exploited"},
            {"source":"AlienVault_OTX","type":"malware","description":"APT28 phishing campaign targeting government","country":"RU","sector":"Government","risk_score":7.0,"apt_group":"","detail":"Fancy Bear spear phishing"},
            {"source":"BBC_World","type":"news","description":"Russian missile strike on Ukrainian energy infrastructure","country":"UA","sector":"Energy","risk_score":6.0,"apt_group":"Sandworm","detail":"Grid attack"},
        ]
        scorer  = RiskScorer()
        ioc_ext = IOCExtractor()
        apt_det = APTDetector()
        trend   = TrendAnalyzer()

        events = await apt_det.detect_batch(sample_events)
        events = await ioc_ext.extract_batch(events)
        events = await scorer.score_batch(events)
        analysis = trend.analyze(events)

        print(f"\n✅ Processados: {len(events)} eventos")
        for e in events:
            print(f"\n[{e['source']}] Score: {e['risk_score']} | APT: {e['apt_group'] or '-'}")
            print(f"  Kill Chain: {e.get('kill_chain',[])} | STRIDE: {e.get('stride',[])}")
            print(f"  IOCs: {e.get('iocs',{})}")
        print(f"\n--- Analise Global ---")
        print(f"Risco Global: {analysis['global_risk']}")
        print(f"Criticos: {analysis['critical_count']} | Alto Risco: {analysis['high_count']}")

    asyncio.run(test())
