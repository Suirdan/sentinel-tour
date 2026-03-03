"""
Motor de Risk Scoring Multissetorial
Calcula score de risco composto considerando múltiplos fatores
"""

import asyncio
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime
import logging

from utils.logger import setup_logger

logger = setup_logger("risk_scorer")


@dataclass
class RiskFactors:
    """Fatores de risco"""
    severity_score: float
    sector_impact: float
    geopolitical_factor: float
    apt_factor: float
    proximity_factor: float


class RiskScorer:
    """
    Calcula risk score composto para eventos
    """
    
    def __init__(self):
        self.weights = {
            "severity": 0.30,
            "sector": 0.25,
            "geopolitical": 0.20,
            "apt": 0.15,
            "proximity": 0.10
        }
        
        # Multiplicadores de setor
        self.sector_weights = {
            "GDS": 1.5,
            "Aviation": 1.4,
            "Maritime": 1.4,
            "Rail": 1.3,
            "Hotels": 1.2,
            "Timeshare": 1.0,
            "Critical Infrastructure": 1.5,
            "General": 1.0
        }
        
        # Multiplicadores geopolíticos
        self.geo_multipliers = {
            "LATAM": 1.2,
            "North America": 1.0,
            "Europe": 1.0,
            "Asia": 1.3,
            "Middle East": 1.4,
            "Global": 1.1
        }
        
    async def score_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Calcula risk score para lote de eventos
        """
        tasks = [self.score_event(event) for event in events]
        return await asyncio.gather(*tasks)
    
    async def score_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calcula risk score composto para evento
        """
        # Calcula componentes individuais
        severity = self._calculate_severity(event)
        sector_impact = self._calculate_sector_impact(event)
        geo_factor = self._calculate_geopolitical_factor(event)
        apt_factor = self._calculate_apt_factor(event)
        proximity = self._calculate_proximity(event)
        
        # Score composto ponderado
        composite_score = (
            severity * self.weights["severity"] +
            sector_impact * self.weights["sector"] +
            geo_factor * self.weights["geopolitical"] +
            apt_factor * self.weights["apt"] +
            proximity * self.weights["proximity"]
        )
        
        # Normaliza para escala 0-10
        final_score = min(10, max(0, composite_score))
        
        # Determina nível
        level = self._determine_level(final_score)
        
        # Atualiza evento
        event['risk_score'] = round(final_score, 2)
        event['risk_level'] = level
        event['risk_factors'] = {
            "severity": round(severity, 2),
            "sector_impact": round(sector_impact, 2),
            "geopolitical": round(geo_factor, 2),
            "apt_factor": round(apt_factor, 2),
            "proximity": round(proximity, 2)
        }
        event['risk_calculation_time'] = datetime.utcnow().isoformat()
        
        # Adiciona recomendações baseadas no score
        event['risk_recommendations'] = self._generate_recommendations(final_score, event)
        
        return event
    
    def _calculate_severity(self, event: Dict[str, Any]) -> float:
        """Calcula score baseado em severidade"""
        severity_map = {
            "critical": 9.0,
            "high": 7.0,
            "medium": 5.0,
            "low": 2.0,
            "info": 0.5
        }
        
        base_score = severity_map.get(event.get('severity', 'medium'), 5.0)
        
        # Aumenta se houver CVE crítico
        if 'cve' in str(event.get('description', '')).lower():
            base_score += 0.5
            
        # Aumenta se houver ransomware
        if 'ransomware' in str(event.get('description', '')).lower():
            base_score += 1.0
            
        return min(10, base_score)
    
    def _calculate_sector_impact(self, event: Dict[str, Any]) -> float:
        """Calcula impacto baseado no setor"""
        sector = event.get('sector', 'General')
        multiplier = self.sector_weights.get(sector, 1.0)
        
        # Base score * multiplier
        base = 5.0
        return min(10, base * multiplier)
    
    def _calculate_geopolitical_factor(self, event: Dict[str, Any]) -> float:
        """Calcula fator geopolítico"""
        region = event.get('geopolitical_region', 'Global')
        multiplier = self.geo_multipliers.get(region, 1.0)
        
        # Aumenta se houver APT envolvido
        if event.get('apt_group'):
            multiplier += 0.3
            
        # Aumenta para regiões em conflito
        if event.get('geopolitical_context', {}).get('country_risk_profile', {}).get('tier') == 'Tier 1':
            multiplier += 0.4
            
        return min(10, 5.0 * multiplier)
    
    def _calculate_apt_factor(self, event: Dict[str, Any]) -> float:
        """Calcula fator baseado em APT"""
        apt_confidence = event.get('apt_confidence', 0)
        
        if apt_confidence == 0:
            return 2.0  # Baixo risco se não houver APT
        
        # Score baseado na confiança do match com APT
        base = 5.0 + (apt_confidence * 5.0)
        
        # Aumenta para APTs Tier 1 (Rússia, China)
        if event.get('apt_group', {}).get('country') in ['Russia', 'China']:
            base += 1.5
            
        return min(10, base)
    
    def _calculate_proximity(self, event: Dict[str, Any]) -> float:
        """Calcula fator de proximidade (temporal e geográfica)"""
        score = 5.0
        
        # Verifica se é evento recente
        try:
            event_time = datetime.fromisoformat(event.get('timestamp', '').replace('Z', '+00:00'))
            hours_ago = (datetime.utcnow() - event_time.replace(tzinfo=None)).total_seconds() / 3600
            
            if hours_ago < 24:
                score += 2.0  # Evento muito recente
            elif hours_ago < 72:
                score += 1.0  # Evento recente
            elif hours_ago > 168:  # 7 dias
                score -= 1.0  # Evento antigo
        except:
            pass
        
        # Proximidade geográfica (foco em LATAM)
        if event.get('geopolitical_region') == 'LATAM':
            score += 1.5
            
        return min(10, max(0, score))
    
    def _determine_level(self, score: float) -> str:
        """Determina nível de risco baseado no score"""
        if score >= 9.0:
            return "Critical"
        elif score >= 7.0:
            return "High"
        elif score >= 4.0:
            return "Medium"
        else:
            return "Low"
    
    def _generate_recommendations(self, score: float, event: Dict[str, Any]) -> List[str]:
        """Gera recomendações baseadas no risk score"""
        recommendations = []
        
        if score >= 9.0:
            recommendations.extend([
                "Immediate incident response activation required",
                "Notify C-level executives immediately",
                "Isolate affected systems if applicable",
                "Engage external threat intelligence support"
            ])
        elif score >= 7.0:
            recommendations.extend([
                "Activate security operations center (SOC)",
                "Review and update threat hunting procedures",
                "Check for indicators of compromise (IOCs)",
                "Notify relevant stakeholders"
            ])
        elif score >= 4.0:
            recommendations.extend([
                "Monitor for related activity",
                "Update detection rules",
                "Brief security team"
            ])
        else:
            recommendations.append("Routine monitoring and logging")
            
        # Recomendações específicas por setor
        sector = event.get('sector')
        if sector == 'GDS':
            recommendations.append("Verify GDS connection integrity and authentication logs")
        elif sector == 'Aviation':
            recommendations.append("Check aviation safety management systems for anomalies")
        elif sector == 'Maritime':
            recommendations.append("Verify AIS and navigation system integrity")
            
        return recommendations