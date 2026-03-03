"""
Detector de APTs (Advanced Persistent Threats)
Correlaciona TTPs com grupos APT conhecidos
"""

import asyncio
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass
from datetime import datetime
import logging

from utils.logger import setup_logger

logger = setup_logger("apt_detector")


@dataclass
class APTMatch:
    """Match com grupo APT"""
    group_name: str
    aliases: List[str]
    country: str
    motivation: str
    matched_techniques: List[str]
    confidence: float
    description: str


class APTDetector:
    """
    Detecta associações com grupos APT baseado em TTPs
    """
    
    def __init__(self):
        self.apt_database = self._load_apt_database()
        
    def _load_apt_database(self) -> Dict[str, Any]:
        """
        Base de dados de grupos APT
        Em produção, carregar de MITRE ATT&CK Groups ou similar
        """
        return {
            "APT28": {
                "aliases": ["Fancy Bear", "Sofacy", "STRONTIUM", "Pawn Storm"],
                "country": "Russia",
                "motivation": "Espionage, Political",
                "sectors": ["Government", "Defense", "Aviation", "Hotels"],
                "techniques": ["T1566", "T1059", "T1071", "T1070", "T1003", "T1021"],
                "description": "Russian state-sponsored group targeting governments and critical infrastructure"
            },
            "APT29": {
                "aliases": ["Cozy Bear", "The Dukes", "CozyDuke"],
                "country": "Russia",
                "motivation": "Espionage",
                "sectors": ["Government", "Healthcare", "Research"],
                "techniques": ["T1566", "T1055", "T1071", "T1041", "T1001"],
                "description": "Russian intelligence group known for sophisticated operations"
            },
            "APT1": {
                "aliases": ["Comment Crew", "Comment Panda", "Shanghai Group"],
                "country": "China",
                "motivation": "Economic Espionage",
                "sectors": ["Technology", "Energy", "Aviation", "Maritime"],
                "techniques": ["T1071", "T1005", "T1021", "T1070", "T1083"],
                "description": "Chinese PLA Unit 61398 targeting intellectual property"
            },
            "APT41": {
                "aliases": ["Winnti", "Barium", "Wicked Panda"],
                "country": "China",
                "motivation": "Espionage, Financial",
                "sectors": ["Gaming", "Healthcare", "Technology", "Hotels"],
                "techniques": ["T1071", "T1055", "T1003", "T1021", "T1486", "T1567"],
                "description": "Chinese group conducting both state-sponsored and financially motivated attacks"
            },
            "Lazarus": {
                "aliases": ["Hidden Cobra", "Guardians of Peace", "ZINC"],
                "country": "North Korea",
                "motivation": "Financial, Espionage, Destructive",
                "sectors": ["Financial", "Entertainment", "Critical Infrastructure"],
                "techniques": ["T1566", "T1059", "T1071", "T1486", "T1499", "T1041"],
                "description": "North Korean state-sponsored group with financial motivation"
            },
            "APT33": {
                "aliases": ["Elfin", "Holmium"],
                "country": "Iran",
                "motivation": "Espionage, Destructive",
                "sectors": ["Energy", "Aviation", "Defense"],
                "techniques": ["T1566", "T1071", "T1486", "T1053", "T1021"],
                "description": "Iranian group targeting aviation and energy sectors"
            },
            "MageCart": {
                "aliases": ["TEMP.MageCart", "Web Skimmer"],
                "country": "Unknown (Multiple groups)",
                "motivation": "Financial",
                "sectors": ["E-commerce", "Hotels", "GDS", "Retail"],
                "techniques": ["T1190", "T1071", "T1052", "T1496"],
                "description": "Multiple groups specializing in web skimming and payment card theft"
            },
            "TA505": {
                "aliases": ["SectorJ04", "GRACEFUL SPIDER"],
                "country": "Russia",
                "motivation": "Financial",
                "sectors": ["Financial", "Retail", "Restaurants"],
                "techniques": ["T1566", "T1059", "T1486", "T1071"],
                "description": "Russian financially motivated group known for Dridex and Locky"
            }
        }
    
    async def detect_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detecta APTs em lote de eventos
        """
        tasks = [self.detect_event(event) for event in events]
        return await asyncio.gather(*tasks)
    
    async def detect_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Detecta possível associação com APTs
        """
        event_techniques = event.get('mitre_techniques', [])
        event_sector = event.get('sector', 'General')
        event_iocs = event.get('ioc_list', [])
        
        if not event_techniques:
            event['apt_group'] = None
            event['apt_confidence'] = 0
            return event
        
        technique_ids = [t.get('technique_id') for t in event_techniques if t.get('technique_id')]
        
        matches = []
        for apt_name, apt_data in self.apt_database.items():
            # Calcula overlap de técnicas
            apt_techniques = set(apt_data['techniques'])
            event_tech_set = set(technique_ids)
            overlap = apt_techniques.intersection(event_tech_set)
            
            if not overlap:
                continue
            
            # Calcula confiança baseada em múltiplos fatores
            technique_score = len(overlap) / len(apt_techniques) if apt_techniques else 0
            
            # Bonus por setor alvo
            sector_match = 1.0 if event_sector in apt_data['sectors'] else 0.5
            
            # Bonus por IOCs conhecidos (em produção, verificar contra IOCs de APT)
            ioc_bonus = 0.1 if event_iocs else 0
            
            confidence = min(0.95, (technique_score * 0.6) + (sector_match * 0.3) + ioc_bonus)
            
            if confidence > 0.3:  # Threshold mínimo
                match = APTMatch(
                    group_name=apt_name,
                    aliases=apt_data['aliases'],
                    country=apt_data['country'],
                    motivation=apt_data['motivation'],
                    matched_techniques=list(overlap),
                    confidence=confidence,
                    description=apt_data['description']
                )
                matches.append(match)
        
        # Ordena por confiança
        matches.sort(key=lambda x: x.confidence, reverse=True)
        
        # Atualiza evento
        if matches:
            top_match = matches[0]
            event['apt_group'] = {
                "name": top_match.group_name,
                "aliases": top_match.aliases,
                "country": top_match.country,
                "motivation": top_match.motivation,
                "matched_techniques": top_match.matched_techniques,
                "confidence": top_match.confidence,
                "description": top_match.description
            }
            event['apt_confidence'] = top_match.confidence
            event['alternative_apt_matches'] = [
                {
                    "name": m.group_name,
                    "confidence": m.confidence
                } for m in matches[1:3]  # Top 3 alternativas
            ]
            
            # Adiciona contexto geopolítico
            event['geopolitical_context'] = self._add_geopolitical_context(top_match)
        else:
            event['apt_group'] = None
            event['apt_confidence'] = 0
            
        return event
    
    def _add_geopolitical_context(self, apt_match: APTMatch) -> Dict[str, Any]:
        """Adiciona contexto geopolítico ao match de APT"""
        country_risk = {
            "Russia": {"tier": "Tier 1", "threat_level": "Critical", "focus": "Espionage, Disruption"},
            "China": {"tier": "Tier 1", "threat_level": "Critical", "focus": "Economic Espionage, IP Theft"},
            "North Korea": {"tier": "Tier 2", "threat_level": "High", "focus": "Financial, Destructive"},
            "Iran": {"tier": "Tier 2", "threat_level": "High", "focus": "Espionage, Destructive, Influence"},
            "Unknown (Multiple groups)": {"tier": "Unknown", "threat_level": "Variable", "focus": "Financial"}
        }
        
        return {
            "origin_country": apt_match.country,
            "country_risk_profile": country_risk.get(apt_match.country, {"tier": "Unknown", "threat_level": "Medium"}),
            "motivation": apt_match.motivation,
            "attribution_confidence": "Medium" if apt_match.confidence > 0.6 else "Low"
        }
    
    def get_apt_by_sector(self, sector: str) -> List[Dict[str, Any]]:
        """Retorna APTs que atacam determinado setor"""
        apts = []
        for name, data in self.apt_database.items():
            if sector in data['sectors']:
                apts.append({
                    "name": name,
                    "country": data['country'],
                    "motivation": data['motivation']
                })
        return apts