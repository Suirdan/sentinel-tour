"""
Normalizador de Dados
Padroniza eventos de diferentes fontes em formato unificado
"""

import asyncio
from typing import List, Dict, Any, Optional
from datetime import datetime
import hashlib
import json
import logging

from utils.logger import setup_logger

logger = setup_logger("normalizer")


class DataNormalizer:
    """
    Normaliza eventos de múltiplas fontes para schema unificado
    """
    
    def __init__(self):
        self.normalization_rules = self._load_rules()
        
    def _load_rules(self) -> Dict[str, Any]:
        """Carrega regras de normalização"""
        return {
            "severity_mapping": {
                "critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0,
                "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1,
                "severe": 4, "important": 3, "warning": 2
            },
            "sector_normalization": {
                "aviation": "Aviation",
                "airline": "Aviation",
                "airport": "Aviation",
                "maritime": "Maritime",
                "port": "Maritime",
                "shipping": "Maritime",
                "hotel": "Hotels",
                "hospitality": "Hotels",
                "gds": "GDS",
                "rail": "Rail",
                "railway": "Rail",
                "train": "Rail",
                "timeshare": "Timeshare",
                "vacation ownership": "Timeshare"
            }
        }
    
    async def normalize_batch(self, raw_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normaliza um lote de eventos de forma assíncrona
        """
        if not raw_events:
            return []
            
        # Processa em paralelo
        tasks = [self.normalize_event(event) for event in raw_events]
        normalized = await asyncio.gather(*tasks)
        
        # Filtra None (eventos inválidos)
        valid_events = [e for e in normalized if e is not None]
        
        logger.info(f"Normalized {len(valid_events)}/{len(raw_events)} events")
        return valid_events
    
    async def normalize_event(self, raw_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Normaliza um único evento para o schema unificado
        """
        try:
            # Gera ID único se não existir
            event_id = raw_event.get('id') or self._generate_id(raw_event)
            
            # Extrai timestamp
            timestamp = self._extract_timestamp(raw_event)
            
            # Normaliza severidade
            severity = self._normalize_severity(raw_event.get('severity') or raw_event.get('risk_level'))
            
            # Normaliza setor
            sector = self._normalize_sector(raw_event.get('sector'))
            
            # Extrai metadados relevantes
            metadata = self._extract_metadata(raw_event)
            
            normalized = {
                "event_id": event_id,
                "timestamp": timestamp,
                "collected_at": raw_event.get('collected_at', datetime.utcnow().isoformat()),
                "source": raw_event.get('source', 'unknown'),
                "source_type": raw_event.get('source_type', 'unknown'),
                "title": self._clean_text(raw_event.get('title', 'Untitled Event')),
                "description": self._clean_text(raw_event.get('description', '')),
                "severity": severity,
                "confidence": raw_event.get('confidence', 0.5),
                "category": raw_event.get('category', 'general'),
                "subcategory": raw_event.get('subcategory', ''),
                "sector": sector,
                "geopolitical_region": raw_event.get('geopolitical_region', 'Global'),
                "ioc_list": [],  # Preenchido pelo IOCExtractor
                "mitre_techniques": [],  # Preenchido pelo MITRECorrelator
                "kill_chain_phase": "",  # Preenchido pelo KillChainAnalyzer
                "threat_actors": raw_event.get('threat_actors', []),
                "affected_systems": raw_event.get('affected_systems', []),
                "metadata": metadata,
                "raw_data": raw_event  # Preserva dados originais
            }
            
            return normalized
            
        except Exception as e:
            logger.error(f"Normalization error: {e}")
            return None
    
    def _generate_id(self, event: Dict[str, Any]) -> str:
        """Gera ID único baseado no conteúdo"""
        content = json.dumps(event, sort_keys=True, default=str)
        hash_obj = hashlib.sha256(content.encode()).hexdigest()[:16]
        return f"sentinel_{hash_obj}"
    
    def _extract_timestamp(self, event: Dict[str, Any]) -> str:
        """Extrai e normaliza timestamp"""
        for field in ['published', 'timestamp', 'date', 'created_at', 'first_seen', 'last_seen']:
            if field in event and event[field]:
                try:
                    # Tenta parse de vários formatos
                    if isinstance(event[field], str):
                        # Remove timezone info se presente
                        ts = event[field].replace('Z', '+00:00')
                        return ts
                    elif isinstance(event[field], datetime):
                        return event[field].isoformat()
                except:
                    continue
        return datetime.utcnow().isoformat()
    
    def _normalize_severity(self, severity: Any) -> str:
        """Normaliza nível de severidade"""
        if not severity:
            return "medium"
            
        severity_str = str(severity).lower()
        
        mapping = self.normalization_rules["severity_mapping"]
        score = mapping.get(severity_str, 2)
        
        reverse_map = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
        return reverse_map.get(score, "medium")
    
    def _normalize_sector(self, sector: Any) -> str:
        """Normaliza nome do setor"""
        if not sector:
            return "General"
            
        sector_str = str(sector).lower()
        
        # Verifica mapeamentos diretos
        for key, value in self.normalization_rules["sector_normalization"].items():
            if key in sector_str:
                return value
                
        # Capitaliza primeira letra
        return sector_str.capitalize()
    
    def _extract_metadata(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Extrai metadados relevantes do evento raw"""
        metadata = {}
        
        # Campos específicos por tipo de fonte
        if event.get('source_type') == 'shodan':
            metadata['ip'] = event.get('ip')
            metadata['port'] = event.get('port')
            metadata['location'] = event.get('location')
            metadata['vulnerabilities'] = event.get('vulnerabilities', [])
            
        elif event.get('source_type') == 'cve':
            metadata['cve_id'] = event.get('cve_id')
            metadata['cvss_score'] = event.get('cvss_score')
            metadata['vendors'] = event.get('vendors', [])
            
        elif event.get('source_type') == 'aviation':
            metadata['icao24'] = event.get('icao24')
            metadata['callsign'] = event.get('callsign')
            metadata['position'] = event.get('position')
            
        elif event.get('source_type') == 'maritime':
            metadata['port_name'] = event.get('port_name')
            metadata['port_type'] = event.get('port_type')
            
        elif event.get('source_type') == 'gds':
            metadata['gds_name'] = event.get('gds_name')
            metadata['status'] = event.get('status')
            
        # Metadados genéricos
        if 'url' in event:
            metadata['source_url'] = event['url']
        if 'tags' in event:
            metadata['tags'] = event['tags']
            
        return metadata
    
    def _clean_text(self, text: Any) -> str:
        """Limpa e trunca texto"""
        if not text:
            return ""
            
        text = str(text)
        # Remove caracteres de controle
        text = ''.join(char for char in text if ord(char) >= 32 or char == '\n')
        # Trunca se necessário
        return text[:5000]