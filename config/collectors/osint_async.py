"""
Coletor OSINT Assíncrono Avançado
Implementa coleta paralela de múltiplas fontes com retry e tratamento de erro robusto
"""

import asyncio
import aiohttp
import aiohttp.client_exceptions
import feedparser
import json
import re
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from dataclasses import dataclass
import logging

from utils.logger import setup_logger
from utils.config_loader import load_config

logger = setup_logger("osint_collector")


@dataclass
class OSINTSource:
    """Configuração de uma fonte OSINT"""
    name: str
    url: str
    type: str  # rss, api, json
    priority: int
    headers: Optional[Dict[str, str]] = None
    timeout: int = 30
    retry_attempts: int = 3


class AsyncHTTPClient:
    """
    Cliente HTTP assíncrono com pool de conexões, retry automático e circuit breaker
    """
    
    def __init__(self, max_connections: int = 50):
        self.max_connections = max_connections
        self.session: Optional[aiohttp.ClientSession] = None
        self.semaphore = asyncio.Semaphore(max_connections)
        self.circuit_breakers: Dict[str, bool] = {}
        
    async def __aenter__(self):
        timeout = aiohttp.ClientTimeout(total=30, connect=10)
        connector = aiohttp.TCPConnector(
            limit=self.max_connections,
            limit_per_host=10,
            enable_cleanup_closed=True,
            force_close=True,
        )
        
        self.session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={
                "User-Agent": "Sentinel-Tour-OSINT/1.0 (Security Research)"
            }
        )
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
            
    async def fetch_with_retry(
        self, 
        url: str, 
        headers: Optional[Dict] = None,
        source_name: str = "unknown"
    ) -> Optional[str]:
        """
        Fetch com retry exponencial e circuit breaker pattern
        """
        if self.circuit_breakers.get(source_name, False):
            logger.warning(f"Circuit breaker open for {source_name}")
            return None
            
        async with self.semaphore:
            for attempt in range(1, 4):  # 3 tentativas
                try:
                    request_headers = {**self.session.headers}
                    if headers:
                        request_headers.update(headers)
                        
                    async with self.session.get(
                        url, 
                        headers=request_headers,
                        ssl=False,  # Algumas fontes CTI usam certificados auto-assinados
                        allow_redirects=True
                    ) as response:
                        
                        if response.status == 429:  # Rate limit
                            wait_time = int(response.headers.get('Retry-After', 60))
                            logger.warning(f"Rate limited on {source_name}, waiting {wait_time}s")
                            await asyncio.sleep(wait_time)
                            continue
                            
                        response.raise_for_status()
                        
                        content_type = response.headers.get('Content-Type', '')
                        
                        if 'application/json' in content_type:
                            data = await response.json()
                            return json.dumps(data)
                        else:
                            return await response.text()
                            
                except aiohttp.ClientError as e:
                    logger.warning(f"Attempt {attempt} failed for {source_name}: {e}")
                    if attempt < 3:
                        wait_time = 2 ** attempt  # Backoff exponencial
                        await asyncio.sleep(wait_time)
                    else:
                        self.circuit_breakers[source_name] = True
                        logger.error(f"All retries failed for {source_name}")
                        
                except Exception as e:
                    logger.error(f"Unexpected error fetching {source_name}: {e}")
                    break
                    
        return None


class OSINTCollector:
    """
    Coletor principal de inteligência de fontes abertas
    """
    
    def __init__(self):
        self.config = load_config()
        self.sources = self._load_sources()
        self.http_client: Optional[AsyncHTTPClient] = None
        
    def _load_sources(self) -> List[OSINTSource]:
        """Carrega configuração de fontes do arquivo de config"""
        sources = []
        
        # Fontes configuradas
        for feed in self.config.collectors.osint.feeds:
            sources.append(OSINTSource(
                name=feed.name,
                url=feed.url,
                type=feed.type,
                priority=feed.priority,
                timeout=self.config.collectors.osint.timeout,
                retry_attempts=self.config.collectors.osint.max_retries
            ))
            
        # Fontes hardcoded adicionais prioritárias para LATAM e Turismo
        additional_sources = [
            OSINTSource(
                name="CISA_Current_Activity",
                url="https://www.cisa.gov/uscert/ncas/current-activity.xml",
                type="rss",
                priority=1
            ),
            OSINTSource(
                name="FBI_IC3",
                url="https://www.ic3.gov/rss.aspx",
                type="rss",
                priority=1
            ),
            OSINTSource(
                name="ENISA_Publications",
                url="https://www.enisa.europa.eu/publications/rss",
                type="rss",
                priority=2
            ),
            OSINTSource(
                name="Travel_Security_Advisories",
                url="https://travel.state.gov/content/travel/en/traveladvisories/traveladvisories.html",
                type="api",
                priority=2
            ),
            OSINTSource(
                name="IATA_Security_Updates",
                url="https://www.iata.org/en/programs/security/",
                type="api",
                priority=2
            ),
            OSINTSource(
                name="IMO_Cyber_Security",
                url="https://www.imo.org/en/OurWork/MaritimeSecurity/Pages/Cyber-security.aspx",
                type="api",
                priority=2
            )
        ]
        
        sources.extend(additional_sources)
        return sources
    
    async def collect_all(self) -> List[Dict[str, Any]]:
        """
        Coleta dados de todas as fontes configuradas de forma paralela
        """
        logger.info(f"Starting collection from {len(self.sources)} OSINT sources")
        
        async with AsyncHTTPClient(max_connections=50) as client:
            self.http_client = client
            
            # Cria tasks para todas as fontes
            tasks = [
                self._collect_from_source(source) 
                for source in self.sources
            ]
            
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
        all_events = []
        for source, result in zip(self.sources, results):
            if isinstance(result, Exception):
                logger.error(f"Failed to collect from {source.name}: {result}")
                continue
                
            if result:
                logger.info(f"Collected {len(result)} events from {source.name}")
                all_events.extend(result)
                
        logger.info(f"Total OSINT events collected: {len(all_events)}")
        return all_events
    
    async def _collect_from_source(
        self, 
        source: OSINTSource
    ) -> List[Dict[str, Any]]:
        """
        Coleta dados de uma fonte específica baseado no tipo
        """
        content = await self.http_client.fetch_with_retry(
            source.url,
            source.headers,
            source.name
        )
        
        if not content:
            return []
            
        if source.type == "rss":
            return self._parse_rss(content, source)
        elif source.type == "api" or source.type == "json":
            return self._parse_json(content, source)
        else:
            return self._parse_generic(content, source)
    
    def _parse_rss(self, content: str, source: OSINTSource) -> List[Dict[str, Any]]:
        """
        Parse de feeds RSS/Atom
        """
        events = []
        
        try:
            feed = feedparser.parse(content)
            
            for entry in feed.entries:
                event = {
                    "id": f"{source.name}_{entry.get('id', '')}",
                    "source": source.name,
                    "source_type": "rss",
                    "title": entry.get('title', ''),
                    "description": entry.get('summary', entry.get('description', '')),
                    "url": entry.get('link', ''),
                    "published": self._parse_date(entry.get('published_parsed') or entry.get('updated_parsed')),
                    "collected_at": datetime.utcnow().isoformat(),
                    "raw_content": str(entry),
                    "category": self._categorize_content(entry.get('title', '') + ' ' + entry.get('summary', '')),
                    "priority": source.priority,
                    "sector": self._detect_sector(entry),
                    "geopolitical_region": self._detect_region(entry)
                }
                events.append(event)
                
        except Exception as e:
            logger.error(f"Error parsing RSS from {source.name}: {e}")
            
        return events
    
    def _parse_json(self, content: str, source: OSINTSource) -> List[Dict[str, Any]]:
        """
        Parse de respostas JSON
        """
        events = []
        
        try:
            data = json.loads(content)
            
            # Adapta para diferentes estruturas de API
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict):
                # Tenta encontrar array de resultados
                items = data.get('data', data.get('results', data.get('items', [data])))
                if not isinstance(items, list):
                    items = [items]
            else:
                items = []
                
            for item in items:
                event = {
                    "id": f"{source.name}_{hash(str(item))}",
                    "source": source.name,
                    "source_type": "api",
                    "title": str(item.get('title', item.get('name', 'Unknown'))),
                    "description": str(item.get('description', item.get('summary', json.dumps(item)))),
                    "url": item.get('url', item.get('link', source.url)),
                    "published": item.get('published', item.get('date', datetime.utcnow().isoformat())),
                    "collected_at": datetime.utcnow().isoformat(),
                    "raw_content": json.dumps(item),
                    "category": self._categorize_content(json.dumps(item)),
                    "priority": source.priority,
                    "sector": self._detect_sector(item),
                    "geopolitical_region": self._detect_region(item)
                }
                events.append(event)
                
        except Exception as e:
            logger.error(f"Error parsing JSON from {source.name}: {e}")
            
        return events
    
    def _parse_generic(self, content: str, source: OSINTSource) -> List[Dict[str, Any]]:
        """
        Parse genérico para conteúdo não estruturado
        """
        # Extrai texto relevante usando regex básico
        events = []
        
        # Tenta extrair títulos e descrições de HTML
        title_match = re.search(r'<title>(.*?)</title>', content, re.IGNORECASE | re.DOTALL)
        title = title_match.group(1) if title_match else f"Content from {source.name}"
        
        event = {
            "id": f"{source.name}_{hash(content[:100])}",
            "source": source.name,
            "source_type": "generic",
            "title": title[:200],
            "description": content[:1000],
            "url": source.url,
            "published": datetime.utcnow().isoformat(),
            "collected_at": datetime.utcnow().isoformat(),
            "raw_content": content[:5000],
            "category": "general",
            "priority": source.priority,
            "sector": "general",
            "geopolitical_region": "global"
        }
        events.append(event)
        
        return events
    
    def _parse_date(self, date_struct) -> str:
        """Converte struct_time para ISO format"""
        if date_struct:
            try:
                dt = datetime(*date_struct[:6])
                return dt.isoformat()
            except:
                pass
        return datetime.utcnow().isoformat()
    
    def _categorize_content(self, text: str) -> str:
        """
        Categoriza conteúdo baseado em keywords
        """
        text_lower = text.lower()
        
        categories = {
            "malware": ["malware", "ransomware", "trojan", "virus", "worm"],
            "apt": ["apt", "advanced persistent threat", "state-sponsored", "nation-state"],
            "vulnerability": ["cve", "vulnerability", "exploit", "zero-day", "0-day"],
            "phishing": ["phishing", "spear-phishing", "social engineering"],
            "ddos": ["ddos", "denial of service", "botnet"],
            "data_breach": ["breach", "data leak", "exposed data", "compromised"],
            "infrastructure": ["critical infrastructure", "scada", "ics", "ot"],
            "aviation": ["airport", "airline", "aviation", "flight", "iata", "icao"],
            "maritime": ["port", "shipping", "maritime", "vessel", "imo", "container"],
            "tourism": ["hotel", "resort", "tourism", "travel", "hospitality", "gds"],
            "financial": ["bank", "financial", "payment", "credit card", "fraud"]
        }
        
        scores = {}
        for cat, keywords in categories.items():
            score = sum(1 for kw in keywords if kw in text_lower)
            if score > 0:
                scores[cat] = score
                
        if scores:
            return max(scores, key=scores.get)
        return "general"
    
    def _detect_sector(self, entry) -> str:
        """Detecta setor afetado baseado no conteúdo"""
        text = str(entry).lower()
        
        if any(x in text for x in ["hotel", "resort", "hospitality", "booking", "airbnb"]):
            return "Hotels"
        elif any(x in text for x in ["amadeus", "sabre", "travelport", "gds", "reservation system"]):
            return "GDS"
        elif any(x in text for x in ["airport", "airline", "aviation", "flight", "iata"]):
            return "Aviation"
        elif any(x in text for x in ["port", "maritime", "shipping", "vessel", "container", "imo"]):
            return "Maritime"
        elif any(x in text for x in ["rail", "train", "railway", "metro"]):
            return "Rail"
        elif any(x in text for x in ["timeshare", "vacation ownership", "rci", "interval international"]):
            return "Timeshare"
            
        return "General"
    
    def _detect_region(self, entry) -> str:
        """Detecta região geopolítica mencionada"""
        text = str(entry).lower()
        
        latam_countries = ["brazil", "brasil", "argentina", "chile", "colombia", "mexico", 
                          "peru", "uruguay", "paraguay", "bolivia", "ecuador", "venezuela"]
        
        if any(country in text for country in latam_countries):
            return "LATAM"
        elif any(x in text for x in ["united states", "usa", "canada", "north america"]):
            return "North America"
        elif any(x in text for x in ["europe", "eu ", "european"]):
            return "Europe"
        elif any(x in text for x in ["asia", "china", "russia", "india", "japan"]):
            return "Asia"
            
        return "Global"