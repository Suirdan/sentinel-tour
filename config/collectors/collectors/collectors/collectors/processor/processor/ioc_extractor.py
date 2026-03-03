"""
Extrator de Indicadores de Comprometimento (IOCs)
Detecta IPs, domínios, hashes, URLs e emails usando regex avançado
"""

import asyncio
import re
import hashlib
import json
from typing import List, Dict, Any, Set, Tuple
from dataclasses import dataclass
from datetime import datetime
import logging

try:
    import spacy
    SPACY_AVAILABLE = True
except ImportError:
    SPACY_AVAILABLE = False

from utils.logger import setup_logger

logger = setup_logger("ioc_extractor")


@dataclass
class IOC:
    """Representação de um Indicador de Comprometimento"""
    value: str
    type: str
    confidence: float
    context: str
    first_seen: str
    source_event: str


class IOCExtractor:
    """
    Extrator avançado de IOCs usando regex e NLP (opcional)
    """
    
    # Patterns regex otimizados
    PATTERNS = {
        'ipv4': re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'),
        'ipv6': re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'),
        'domain': re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'),
        'url': re.compile(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[^\s]*'),
        'md5': re.compile(r'\b[a-fA-F0-9]{32}\b'),
        'sha1': re.compile(r'\b[a-fA-F0-9]{40}\b'),
        'sha256': re.compile(r'\b[a-fA-F0-9]{64}\b'),
        'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
        'cve': re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE),
        'bitcoin': re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\bbc1[a-z0-9]{39,59}\b'),
        'file_path': re.compile(r'(?:[A-Za-z]:\\|/)(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*'),
        'registry_key': re.compile(r'HKEY_[A-Z_]+\\[\\w\\]+', re.IGNORECASE)
    }
    
    # Domínios a ignorar (false positives comuns)
    IGNORE_DOMAINS = {
        'example.com', 'test.com', 'localhost', 'google.com', 
        'microsoft.com', 'github.com', 'w3.org', 'schema.org',
        'ietf.org', 'iana.org', 'arin.net', 'ripe.net'
    }
    
    # IPs privados a ignorar
    PRIVATE_IPS = re.compile(r'^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|0\.|255\.)')
    
    def __init__(self):
        self.nlp = None
        if SPACY_AVAILABLE:
            try:
                self.nlp = spacy.load("en_core_web_sm")
                logger.info("spaCy loaded successfully")
            except:
                logger.warning("spaCy model not available, using regex only")
    
    async def extract_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Extrai IOCs de um lote de eventos
        """
        tasks = [self.extract_from_event(event) for event in events]
        results = await asyncio.gather(*tasks)
        return results
    
    async def extract_from_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extrai IOCs de um único evento
        """
        # Combina campos de texto para análise
        text_to_analyze = f"{event.get('title', '')} {event.get('description', '')}"
        if 'raw_data' in event:
            text_to_analyze += f" {str(event['raw_data'])}"
            
        event_id = event.get('event_id', hashlib.md5(text_to_analyze[:100].encode()).hexdigest())
        iocs = []
        
        # Extração por regex
        regex_iocs = self._extract_with_regex(text_to_analyze, event_id)
        iocs.extend(regex_iocs)
        
        # Extração por NLP se disponível
        if self.nlp:
            nlp_iocs = await self._extract_with_nlp(text_to_analyze, event_id)
            iocs.extend(nlp_iocs)
        
        # Deduplica e valida
        unique_iocs = self._deduplicate_iocs(iocs)
        validated_iocs = self._validate_iocs(unique_iocs)
        
        # Atualiza evento
        event['ioc_list'] = [ioc.__dict__ for ioc in validated_iocs]
        event['iocs_extracted'] = len(validated_iocs)
        
        # Adiciona metadados de IOCs ao evento
        event['has_malware_hash'] = any(ioc.type in ['md5', 'sha1', 'sha256'] for ioc in validated_iocs)
        event['has_network_ioc'] = any(ioc.type in ['ipv4', 'domain', 'url'] for ioc in validated_iocs)
        
        return event
    
    def _extract_with_regex(self, text: str, event_id: str) -> List[IOC]:
        """Extrai IOCs usando regex"""
        iocs = []
        
        for ioc_type, pattern in self.PATTERNS.items():
            matches = pattern.finditer(text)
            for match in matches:
                value = match.group(0)
                
                # Validações específicas
                if ioc_type == 'ipv4' and self.PRIVATE_IPS.match(value):
                    continue
                if ioc_type == 'domain' and value.lower() in self.IGNORE_DOMAINS:
                    continue
                    
                # Calcula confiança baseada em contexto
                confidence = self._calculate_confidence(value, ioc_type, text, match.start())
                
                ioc = IOC(
                    value=value,
                    type=ioc_type,
                    confidence=confidence,
                    context=text[max(0, match.start()-50):min(len(text), match.end()+50)],
                    first_seen=datetime.utcnow().isoformat(),
                    source_event=event_id
                )
                iocs.append(ioc)
                
        return iocs
    
    async def _extract_with_nlp(self, text: str, event_id: str) -> List[IOC]:
        """Extrai IOCs usando spaCy NER (se disponível)"""
        if not self.nlp:
            return []
            
        # Executa NLP em thread separada para não bloquear
        loop = asyncio.get_event_loop()
        doc = await loop.run_in_executor(None, self.nlp, text)
        
        iocs = []
        
        # Procura por entidades que podem ser IOCs
        for ent in doc.ents:
            if ent.label_ in ['ORG', 'PRODUCT', 'GPE']:
                # Verifica se parece um domínio
                if '.' in ent.text and not ent.text.startswith(' '):
                    potential_domain = ent.text.strip()
                    if self.PATTERNS['domain'].match(potential_domain):
                        if potential_domain.lower() not in self.IGNORE_DOMAINS:
                            ioc = IOC(
                                value=potential_domain,
                                type='domain',
                                confidence=0.6,
                                context=text[max(0, ent.start_char-30):min(len(text), ent.end_char+30)],
                                first_seen=datetime.utcnow().isoformat(),
                                source_event=event_id
                            )
                            iocs.append(ioc)
                            
        return iocs
    
    def _calculate_confidence(self, value: str, ioc_type: str, context: str, position: int) -> float:
        """Calcula score de confiança do IOC"""
        confidence = 0.7  # Base
        
        # Aumenta confiança baseado em contexto malicioso
        malicious_keywords = ['malware', 'malicious', 'c2', 'command and control', 
                             'backdoor', 'trojan', 'exploit', 'phishing', 'spam']
        context_lower = context.lower()
        
        for keyword in malicious_keywords:
            if keyword in context_lower:
                confidence += 0.1
                break
                
        # Aumenta para hashes (raro ter falso positivo)
        if ioc_type in ['md5', 'sha1', 'sha256']:
            confidence += 0.2
            
        # Diminui para domains genéricos
        if ioc_type == 'domain' and len(value.split('.')) > 3:
            confidence -= 0.1
            
        return min(0.95, max(0.3, confidence))
    
    def _deduplicate_iocs(self, iocs: List[IOC]) -> List[IOC]:
        """Remove IOCs duplicados mantendo o de maior confiança"""
        seen = {}
        for ioc in iocs:
            key = (ioc.value.lower(), ioc.type)
            if key not in seen or seen[key].confidence < ioc.confidence:
                seen[key] = ioc
        return list(seen.values())
    
    def _validate_iocs(self, iocs: List[IOC]) -> List[IOC]:
        """Validação final de IOCs"""
        validated = []
        
        for ioc in iocs:
            # Validações específicas por tipo
            if ioc.type == 'md5' and len(ioc.value) != 32:
                continue
            if ioc.type == 'sha1' and len(ioc.value) != 40:
                continue
            if ioc.type == 'sha256' and len(ioc.value) != 64:
                continue
            if ioc.type == 'ipv4':
                # Validação extra de IP
                parts = ioc.value.split('.')
                if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                    continue
                    
            validated.append(ioc)
            
        return validated
    
    def enrich_ioc(self, ioc: IOC) -> Dict[str, Any]:
        """
        Enriquece IOC com informações adicionais (whois, geolocation, etc)
        """
        enriched = ioc.__dict__.copy()
        
        if ioc.type == 'ipv4':
            enriched['reputation'] = self._check_ip_reputation(ioc.value)
        elif ioc.type == 'domain':
            enriched['reputation'] = self._check_domain_reputation(ioc.value)
            
        return enriched
    
    def _check_ip_reputation(self, ip: str) -> Dict[str, Any]:
        """Placeholder para verificação de reputação de IP"""
        # Em produção, integrar com VirusTotal, AbuseIPDB, etc
        return {"status": "unknown", "sources": []}
    
    def _check_domain_reputation(self, domain: str) -> Dict[str, Any]:
        """Placeholder para verificação de reputação de domínio"""
        return {"status": "unknown", "sources": []}