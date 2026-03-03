"""
Sentinel Tour - Coletores Reais
AlienVault OTX + CISA KEV + MITRE ATT&CK
"""

import aiohttp
import asyncio
import logging
from datetime import datetime
from typing import List, Dict, Any

logger = logging.getLogger("collectors.osint")

OTX_API_KEY = "4d16eb9b9e597b8858becd1e7d93debf2c4bb317ae5f9bec33649dec24a0a587"
OTX_BASE = "https://otx.alienvault.com/api/v1"
CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# URL corrigida do MITRE ATT&CK
MITRE_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
MITRE_URL_ALT = "https://attack.mitre.org/docs/enterprise-attack/enterprise-attack.json"


class AlienVaultCollector:
    def __init__(self):
        self.headers = {"X-OTX-API-KEY": OTX_API_KEY}

    async def get_recent_pulses(self, session) -> List[Dict]:
        try:
            url = f"{OTX_BASE}/pulses/subscribed?limit=20"
            async with session.get(url, headers=self.headers, timeout=aiohttp.ClientTimeout(total=15)) as r:
                if r.status == 200:
                    data = await r.json()
                    pulses = data.get("results", [])
                    events = []
                    for p in pulses:
                        for ioc in p.get("indicators", [])[:5]:
                            events.append({
                                "source": "AlienVault_OTX",
                                "type": ioc.get("type", "unknown"),
                                "indicator": ioc.get("indicator", ""),
                                "description": p.get("name", ""),
                                "tags": p.get("tags", []),
                                "sector": self._map_sector(p.get("tags", [])),
                                "risk_score": 7.0,
                                "timestamp": p.get("modified", datetime.utcnow().isoformat()),
                                "country": p.get("targeted_countries", ["Global"])[0] if p.get("targeted_countries") else "Global",
                                "apt_group": p.get("adversary", ""),
                                "raw": {"pulse_id": p.get("id"), "tlp": p.get("tlp", "white")},
                            })
                    logger.info(f"AlienVault: {len(events)} IOCs coletados")
                    return events
        except Exception as e:
            logger.error(f"AlienVault erro: {e}")
        return []

    def _map_sector(self, tags: list) -> str:
        tag_map = {
            "finance": "Finance", "bank": "Finance",
            "government": "Government", "gov": "Government",
            "transport": "Transport", "aviation": "Transport",
            "tourism": "Tourism", "hotel": "Tourism",
            "energy": "Energy", "oil": "Energy",
            "tech": "Tech", "software": "Tech",
        }
        for tag in [t.lower() for t in tags]:
            for key, sector in tag_map.items():
                if key in tag:
                    return sector
        return "Tech"


class CISACollector:
    async def get_known_exploited(self, session) -> List[Dict]:
        try:
            async with session.get(CISA_URL, timeout=aiohttp.ClientTimeout(total=20)) as r:
                if r.status == 200:
                    data = await r.json()
                    vulns = data.get("vulnerabilities", [])
                    events = []
                    for v in sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)[:30]:
                        events.append({
                            "source": "CISA_KEV",
                            "type": "vulnerability",
                            "indicator": v.get("cveID", ""),
                            "description": v.get("vulnerabilityName", ""),
                            "sector": self._map_sector(v.get("product", ""), v.get("vendorProject", "")),
                            "risk_score": 8.5,
                            "timestamp": v.get("dateAdded", datetime.utcnow().isoformat()),
                            "country": "Global",
                            "apt_group": "",
                            "raw": {
                                "vendor": v.get("vendorProject"),
                                "product": v.get("product"),
                                "due_date": v.get("dueDate"),
                                "required_action": v.get("requiredAction"),
                            },
                        })
                    logger.info(f"CISA: {len(events)} vulnerabilidades coletadas")
                    return events
        except Exception as e:
            logger.error(f"CISA erro: {e}")
        return []

    def _map_sector(self, product: str, vendor: str) -> str:
        text = f"{product} {vendor}".lower()
        if any(k in text for k in ["cisco", "router", "firewall"]): return "Tech"
        if any(k in text for k in ["scada", "ics", "industrial"]): return "Energy"
        return "Tech"


class MITRECollector:
    _cache = None
    _cache_time = None

    async def get_recent_techniques(self, session) -> List[Dict]:
        try:
            now = datetime.utcnow()
            if self._cache and self._cache_time and (now - self._cache_time).seconds < 3600:
                return self._cache

            # Tenta URL principal primeiro, depois alternativa
            for url in [MITRE_URL, MITRE_URL_ALT]:
                try:
                    headers = {"Accept": "application/json"}
                    async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=30)) as r:
                        content_type = r.headers.get("Content-Type", "")
                        text = await r.text()
                        
                        import json
                        data = json.loads(text)
                        objects = data.get("objects", [])
                        techniques = [o for o in objects if o.get("type") == "attack-pattern" and not o.get("revoked")]

                        events = []
                        for t in techniques[:50]:
                            ext_refs = t.get("external_references", [{}])
                            tid = ext_refs[0].get("external_id", "") if ext_refs else ""
                            events.append({
                                "source": "MITRE_ATTACK",
                                "type": "technique",
                                "indicator": tid,
                                "description": t.get("name", ""),
                                "sector": self._map_sector(t.get("x_mitre_platforms", [])),
                                "risk_score": self._calc_risk(t),
                                "timestamp": t.get("modified", datetime.utcnow().isoformat()),
                                "country": "Global",
                                "apt_group": "",
                                "raw": {
                                    "platforms": t.get("x_mitre_platforms", []),
                                    "tactics": [p.get("phase_name") for p in t.get("kill_chain_phases", [])],
                                },
                            })

                        MITRECollector._cache = events
                        MITRECollector._cache_time = now
                        logger.info(f"MITRE: {len(events)} tecnicas coletadas")
                        return events
                except Exception as e2:
                    logger.warning(f"MITRE URL {url} falhou: {e2}")
                    continue

        except Exception as e:
            logger.error(f"MITRE erro geral: {e}")
        return []

    def _map_sector(self, platforms: list) -> str:
        p = [x.lower() for x in platforms]
        if "ics" in p: return "Energy"
        return "Tech"

    def _calc_risk(self, technique: dict) -> float:
        score = 5.0
        tactics = [p.get("phase_name", "") for p in technique.get("kill_chain_phases", [])]
        if "exfiltration" in tactics: score += 2
        if "impact" in tactics: score += 2
        if "persistence" in tactics: score += 1
        if "privilege-escalation" in tactics: score += 1
        return min(10.0, score)


class OSINTCollector:
    def __init__(self):
        self.otx = AlienVaultCollector()
        self.cisa = CISACollector()
        self.mitre = MITRECollector()

    async def collect_all(self) -> List[Dict[str, Any]]:
        async with aiohttp.ClientSession() as session:
            results = await asyncio.gather(
                self.otx.get_recent_pulses(session),
                self.cisa.get_known_exploited(session),
                self.mitre.get_recent_techniques(session),
                return_exceptions=True,
            )
            all_events = []
            names = ["OTX", "CISA", "MITRE"]
            for name, result in zip(names, results):
                if isinstance(result, Exception):
                    logger.error(f"{name} falhou: {result}")
                else:
                    all_events.extend(result)
            logger.info(f"Total coletado: {len(all_events)} eventos")
            return all_events


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    async def test():
        collector = OSINTCollector()
        events = await collector.collect_all()
        print(f"\n✅ Total: {len(events)} eventos")
        by_source = {}
        for e in events:
            by_source[e["source"]] = by_source.get(e["source"], 0) + 1
        print("\n--- Por fonte ---")
        for src, count in by_source.items():
            print(f"  {src}: {count}")
        print("\n--- Exemplos ---")
        for e in events[:5]:
            print(f"[{e['source']}] {e['indicator']} | {e['description'][:60]} | Risco: {e['risk_score']}")

    asyncio.run(test())
