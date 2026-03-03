"""
Coletor de Dados de Transporte e Infraestrutura Crítica
Monitora aviação, marítimo e ferroviário
"""

import asyncio
import aiohttp
from typing import List, Dict, Any, Optional
from datetime import datetime
import json
import logging

from utils.logger import setup_logger

logger = setup_logger("transport_collector")


class TransportCollector:
    """
    Coletor especializado em infraestrutura de transporte crítica
    """
    
    def __init__(self):
        self.aviation_apis = {
            "opensky": "https://opensky-network.org/api/states/all",
            "opensky_flights": "https://opensky-network.org/api/flights/all"
        }
        self.maritime_apis = {
            "vesselfinder": None,  # Requires API key
            "marinetraffic": None   # Requires API key
        }
        
    async def collect_transport_data(self) -> List[Dict[str, Any]]:
        """
        Coleta dados de transporte de múltiplas fontes
        """
        logger.info("Starting transport data collection...")
        
        tasks = [
            self._collect_aviation_data(),
            self._collect_maritime_data(),
            self._collect_rail_data()
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        all_data = []
        for result in results:
            if isinstance(result, Exception):
                logger.error(f"Transport collection error: {result}")
                continue
            if result:
                all_data.extend(result)
                
        logger.info(f"Total transport events collected: {len(all_data)}")
        return all_data
    
    async def _collect_aviation_data(self) -> List[Dict[str, Any]]:
        """
        Coleta dados de tráfego aéreo e incidentes de aviação
        """
        events = []
        
        # OpenSky Network - dados de voo em tempo real
        async with aiohttp.ClientSession() as session:
            try:
                # Busca voos ativos na região LATAM
                params = {
                    "lamin": -55,  # Latitude min
                    "lamax": 15,   # Latitude max
                    "lomin": -95,  # Longitude min
                    "lomax": -30   # Longitude max
                }
                
                async with session.get(
                    self.aviation_apis["opensky"],
                    params=params,
                    timeout=30
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        states = data.get('states', [])
                        
                        # Processa apenas voos com callsign identificável
                        for state in states[:100]:  # Limita processamento
                            if state[1] and state[1].strip():  # Callsign
                                event = {
                                    "id": f"aviation_{state[0]}_{int(datetime.utcnow().timestamp())}",
                                    "source": "OpenSky Network",
                                    "source_type": "aviation",
                                    "title": f"Aircraft: {state[1].strip()}",
                                    "description": f"Flight tracking data for {state[1].strip()}",
                                    "icao24": state[0],
                                    "callsign": state[1].strip() if state[1] else None,
                                    "origin_country": state[2],
                                    "position": {
                                        "longitude": state[5],
                                        "latitude": state[6],
                                        "altitude": state[7],
                                        "velocity": state[9],
                                        "heading": state[10]
                                    },
                                    "on_ground": state[8],
                                    "last_contact": state[4],
                                    "collected_at": datetime.utcnow().isoformat(),
                                    "category": "aviation_tracking",
                                    "sector": "Aviation",
                                    "geopolitical_region": self._classify_flight_region(state)
                                }
                                events.append(event)
                                
            except Exception as e:
                logger.error(f"OpenSky collection error: {e}")
        
        # Dados de incidentes de aviação (simulado - em produção usaria Aviation Herald API)
        incidents = await self._fetch_aviation_incidents()
        events.extend(incidents)
        
        return events
    
    async def _fetch_aviation_incidents(self) -> List[Dict[str, Any]]:
        """Busca incidentes de aviação de fontes públicas"""
        # Em produção, integrar com Aviation Herald, ASN, etc
        # Por enquanto, retorna estrutura vazia para ser preenchida por outras fontes
        return []
    
    def _classify_flight_region(self, state: List) -> str:
        """Classifica região do voo baseado em coordenadas"""
        lat = state[6] if state[6] else 0
        lon = state[5] if state[5] else 0
        
        # Bounding boxes aproximados
        if -55 <= lat <= 15 and -95 <= lon <= -30:
            return "LATAM"
        elif 25 <= lat <= 50 and -130 <= lon <= -60:
            return "North America"
        elif 35 <= lat <= 75 and -15 <= lon <= 45:
            return "Europe"
            
        return "Other"
    
    async def _collect_maritime_data(self) -> List[Dict[str, Any]]:
        """
        Coleta dados de tráfego marítimo
        """
        events = []
        
        # Dados de portos e navios (simulação estruturada)
        # Em produção, integrar com MarineTraffic API, AISHub, etc
        
        port_data = [
            {"name": "Port of Santos", "country": "BR", "lat": -23.9608, "lon": -46.3331, "type": "container"},
            {"name": "Port of Buenos Aires", "country": "AR", "lat": -34.6037, "lon": -58.3816, "type": "multipurpose"},
            {"name": "Valparaíso", "country": "CL", "lat": -33.0472, "lon": -71.6127, "type": "container"},
            {"name": "Cartagena", "country": "CO", "lat": 10.3910, "lon": -75.4794, "type": "container"},
            {"name": "Manzanillo", "country": "MX", "lat": 19.1138, "lon": -104.3385, "type": "container"}
        ]
        
        for port in port_data:
            event = {
                "id": f"maritime_port_{port['name'].replace(' ', '_')}",
                "source": "Maritime Intelligence",
                "source_type": "maritime",
                "title": f"Port: {port['name']}",
                "description": f"Critical maritime infrastructure monitoring - {port['type']} port",
                "port_name": port['name'],
                "country": port['country'],
                "location": {
                    "latitude": port['lat'],
                    "longitude": port['lon']
                },
                "port_type": port['type'],
                "status": "operational",
                "collected_at": datetime.utcnow().isoformat(),
                "category": "maritime_infrastructure",
                "sector": "Maritime",
                "geopolitical_region": "LATAM" if port['country'] in ['BR', 'AR', 'CL', 'CO', 'MX'] else "Global",
                "risk_factors": self._assess_port_risk(port)
            }
            events.append(event)
        
        # Simula dados AIS de navios de interesse
        vessel_events = await self._generate_vessel_intelligence()
        events.extend(vessel_events)
        
        return events
    
    async def _generate_vessel_intelligence(self) -> List[Dict[str, Any]]:
        """Gera inteligência de embarcações críticas"""
        # Em produção, dados reais de AIS
        return []
    
    def _assess_port_risk(self, port: Dict) -> List[str]:
        """Avalia fatores de risco de portos"""
        risks = []
        
        # Portos de alto volume são alvos prioritários
        high_volume_ports = ["Port of Santos", "Manzanillo", "Cartagena"]
        if port['name'] in high_volume_ports:
            risks.append("high_volume_target")
            
        # Análise geopolítica
        if port['country'] in ['MX', 'CO']:
            risks.append("security_challenges")
            
        return risks
    
    async def _collect_rail_data(self) -> List[Dict[str, Any]]:
        """
        Coleta dados de infraestrutura ferroviária
        """
        events = []
        
        # Monitoramento de infraestrutura ferroviária crítica LATAM
        rail_networks = [
            {"name": "Ferrovia Norte-Sul", "country": "BR", "operator": "VLI", "criticality": "high"},
            {"name": "Ferrovia Carajás", "country": "BR", "operator": "Vale", "criticality": "critical"},
            {"name": "Ferrocarril Central", "country": "AR", "operator": "Trenes Argentinos", "criticality": "high"},
            {"name": "Ferrocarril del Pacífico", "country": "CL", "operator": "EFE", "criticality": "medium"},
            {"name": "Ferrocarril del Sureste", "country": "MX", "operator": "Ferrosur", "criticality": "high"}
        ]
        
        for rail in rail_networks:
            event = {
                "id": f"rail_{rail['name'].replace(' ', '_')}",
                "source": "Rail Infrastructure Monitor",
                "source_type": "rail",
                "title": f"Rail Network: {rail['name']}",
                "description": f"Critical rail infrastructure - {rail['operator']}",
                "network_name": rail['name'],
                "operator": rail['operator'],
                "country": rail['country'],
                "criticality_level": rail['criticality'],
                "collected_at": datetime.utcnow().isoformat(),
                "category": "rail_infrastructure",
                "sector": "Rail",
                "geopolitical_region": "LATAM",
                "risk_level": rail['criticality']
            }
            events.append(event)
            
        return events