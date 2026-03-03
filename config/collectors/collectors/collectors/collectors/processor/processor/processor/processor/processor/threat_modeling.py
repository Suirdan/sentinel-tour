"""
Modelagem de Ameaças STRIDE + Admiralty
Aplica modelagem STRIDE e sistema de classificação Admiralty
"""

import asyncio
from typing import List, Dict, Any, Optional, Set
from enum import Enum
from dataclasses import dataclass
from datetime import datetime
import logging

from utils.logger import setup_logger

logger = setup_logger("threat_modeling")


class STRIDECategory(Enum):
    """Categorias STRIDE"""
    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


@dataclass
class AdmiraltyRating:
    """Sistema de classificação Admiralty"""
    reliability: str  # A-F
    credibility: str  # 1-6
    code: str  # Ex: A1, B2, etc
    
    
class STRIDEAnalyzer:
    """
    Analisador de ameaças baseado em modelo STRIDE + Admiralty
    """
    
    # Indicadores por categoria STRIDE
    STRIDE_INDICATORS = {
        STRIDECategory.SPOOFING: [
            "impersonation", "fake identity", "spoof", "masquerade", "fake email",
            "domain spoofing", "caller id spoofing", "identity theft"
        ],
        STRIDECategory.TAMPERING: [
            "modify", "alter", "tamper", "change data", "unauthorized modification",
            "data manipulation", "parameter tampering", "request tampering"
        ],
        STRIDECategory.REPUDIATION: [
            "deny action", "no logs", "log deletion", "cover tracks", "repudiation",
            "non-repudiation", "audit failure", "insufficient logging"
        ],
        STRIDECategory.INFORMATION_DISCLOSURE: [
            "data leak", "information disclosure", "exposure", "unauthorized access",
            "data breach", "confidential data", "sensitive information", "privacy"
        ],
        STRIDECategory.DENIAL_OF_SERVICE: [
            "dos", "ddos", "denial of service", "service disruption", "availability",
            "resource exhaustion", "flood", "overload", "crash", "unavailable"
        ],
        STRIDECategory.ELEVATION_OF_PRIVILEGE: [
            "privilege escalation", "unauthorized elevation", "admin access", "root",
            "system access", "privilege abuse", "permission bypass", "sudo"
        ]
    }
    
    # Matriz de probabilidade vs impacto
    RISK_MATRIX = {
        (1, 1): "Low", (1, 2): "Low", (1, 3): "Medium",
        (2, 1): "Low", (2, 2): "Medium", (2, 3): "High",
        (3, 1): "Medium", (3, 2): "High", (3, 3): "Critical"
    }
    
    def __init__(self):
        pass
        
    async def analyze_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analisa lote de eventos
        """
        tasks = [self.analyze_event(event) for event in events]
        return await asyncio.gather(*tasks)
    
    async def analyze_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Aplica modelagem STRIDE + Admiralty ao evento
        """
        text = f"{event.get('title', '')} {event.get('description', '')}".lower()
        
        # Análise STRIDE
        stride_categories = self._analyze_stride(text)
        
        # Cálculo Admiralty
        admiralty = self._calculate_admiralty(event, stride_categories)
        
        # Avaliação de risco
        risk_assessment = self._assess_risk(event, stride_categories)
        
        # Atualiza evento
        event['stride_categories'] = [cat.value for cat in stride_categories]
        event['stride_analysis'] = {
            "categories_detected": len(stride_categories),
            "primary_threat": stride_categories[0].value if stride_categories else "Unknown"
        }
        
        event['admiralty_rating'] = {
            "code": admiralty.code,
            "reliability": admiralty.reliability,
            "credibility": admiralty.credibility,
            "description": self._interpret_admiralty(admiralty)
        }
        
        event['threat_modeling'] = {
            "risk_level": risk_assessment['level'],
            "probability": risk_assessment['probability'],
            "impact": risk_assessment['impact'],
            "risk_score": risk_assessment['score'],
            "mitigation_priority": risk_assessment['priority']
        }
        
        return event
    
    def _analyze_stride(self, text: str) -> List[STRIDECategory]:
        """Detecta categorias STRIDE no texto"""
        detected = []
        scores = {}
        
        for category, indicators in self.STRIDE_INDICATORS.items():
            score = 0
            for indicator in indicators:
                if indicator in text:
                    score += 1
            if score > 0:
                scores[category] = score
                
        # Ordena por score e retorna top categorias
        sorted_categories = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        return [cat for cat, _ in sorted_categories[:3]]
    
    def _calculate_admiralty(self, event: Dict[str, Any], stride_cats: List[STRIDECategory]) -> AdmiraltyRating:
        """
        Calcula classificação Admiralty (confiabilidade + credibilidade)
        """
        # Confiabilidade da fonte (A = Completely reliable, F = Cannot be judged)
        source_reliability = {
            "MITRE ATT&CK": "A",
            "CISA": "A",
            "FBI": "A",
            "NVD": "B",
            "Shodan": "B",
            "OSINT": "C",
            "RSS": "C",
            "unknown": "E"
        }
        
        source = event.get('source', 'unknown')
        reliability = source_reliability.get(source, "D")
        
        # Credibilidade da informação (1 = Confirmed, 6 = Cannot be judged)
        confidence_score = event.get('confidence', 0.5)
        ioc_count = len(event.get('ioc_list', []))
        mitre_count = len(event.get('mitre_techniques', []))
        
        # Calcula nível de credibilidade
        if confidence_score >= 0.8 and ioc_count > 0:
            credibility = "1"  # Confirmed
        elif confidence_score >= 0.6 or ioc_count > 0:
            credibility = "2"  # Probably True
        elif confidence_score >= 0.4 or mitre_count > 0:
            credibility = "3"  # Possibly True
        elif confidence_score >= 0.2:
            credibility = "4"  # Doubtful
        else:
            credibility = "5"  # Improbable
            
        code = f"{reliability}{credibility}"
        
        return AdmiraltyRating(
            reliability=reliability,
            credibility=credibility,
            code=code
        )
    
    def _interpret_admiralty(self, rating: AdmiraltyRating) -> str:
        """Interpreta código Admiralty"""
        reliability_desc = {
            "A": "Completely reliable",
            "B": "Usually reliable",
            "C": "Fairly reliable",
            "D": "Not usually reliable",
            "E": "Unreliable",
            "F": "Reliability cannot be judged"
        }
        
        credibility_desc = {
            "1": "Confirmed",
            "2": "Probably true",
            "3": "Possibly true",
            "4": "Doubtful",
            "5": "Improbable",
            "6": "Truth cannot be judged"
        }
        
        return f"{reliability_desc.get(rating.reliability, 'Unknown')} / {credibility_desc.get(rating.credibility, 'Unknown')}"
    
    def _assess_risk(self, event: Dict[str, Any], stride_cats: List[STRIDECategory]) -> Dict[str, Any]:
        """Avalia nível de risco baseado em probabilidade e impacto"""
        
        # Probabilidade (1-3)
        prob_factors = {
            "has_iocs": 1 if event.get('ioc_list') else 0,
            "has_mitre": 1 if event.get('mitre_techniques') else 0,
            "is_apt": 1 if event.get('apt_group') else 0,
            "high_confidence": 1 if event.get('confidence', 0) > 0.7 else 0
        }
        probability = min(3, sum(prob_factors.values()) + 1)
        
        # Impacto (1-3)
        severity_map = {"low": 1, "medium": 2, "high": 3, "critical": 3}
        base_impact = severity_map.get(event.get('severity', 'medium'), 2)
        
        # Aumenta impacto para infraestrutura crítica
        critical_sectors = ["GDS", "Aviation", "Maritime", "Critical Infrastructure"]
        sector_multiplier = 1.5 if event.get('sector') in critical_sectors else 1.0
        
        impact = min(3, int(base_impact * sector_multiplier))
        
        # Determina nível de risco
        risk_level = self.RISK_MATRIX.get((probability, impact), "Medium")
        
        # Score numérico (0-100)
        score = ((probability * impact) / 9) * 100
        
        return {
            "probability": probability,
            "impact": impact,
            "level": risk_level,
            "score": round(score, 1),
            "priority": "Immediate" if risk_level == "Critical" else "High" if risk_level == "High" else "Normal"
        }
    