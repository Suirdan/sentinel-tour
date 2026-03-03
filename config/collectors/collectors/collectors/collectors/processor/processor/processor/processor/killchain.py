"""
Analisador Cyber Kill Chain
Mapeia eventos para as fases da cadeia de matança cibernética
"""

import asyncio
from typing import List, Dict, Any, Optional
from enum import Enum
from dataclasses import dataclass
import logging

from utils.logger import setup_logger

logger = setup_logger("killchain_analyzer")


class KillChainPhase(Enum):
    """Fases da Cyber Kill Chain"""
    RECONNAISSANCE = "reconnaissance"
    WEAPONIZATION = "weaponization"
    DELIVERY = "delivery"
    EXPLOITATION = "exploitation"
    INSTALLATION = "installation"
    COMMAND_AND_CONTROL = "command-and-control"
    ACTIONS_ON_OBJECTIVES = "actions-on-objectives"


@dataclass
class KillChainAnalysis:
    """Resultado da análise de Kill Chain"""
    primary_phase: str
    confidence: float
    indicators: List[str]
    progression: List[str]  # Fases prováveis subsequentes


class KillChainAnalyzer:
    """
    Analisador de fases da Cyber Kill Chain
    """
    
    # Keywords por fase
    PHASE_INDICATORS = {
        KillChainPhase.RECONNAISSANCE: [
            "scan", "scanning", "enumeration", "recon", "footprinting",
            "information gathering", "osint", "social engineering", "phishing recon",
            "network mapping", "port scan", "vulnerability scan"
        ],
        KillChainPhase.WEAPONIZATION: [
            "malware creation", "exploit development", "payload", "backdoor",
            "trojan", "virus creation", "weaponize", "malicious document",
            "infected file", "malicious payload"
        ],
        KillChainPhase.DELIVERY: [
            "phishing email", "spear phishing", "malicious attachment", "drive-by",
            "watering hole", "usb drop", "supply chain", "email delivery",
            "web delivery", "malicious link"
        ],
        KillChainPhase.EXPLOITATION: [
            "exploit", "vulnerability", "cve", "zero-day", "remote code execution",
            "rce", "sql injection", "xss", "buffer overflow", "privilege escalation",
            "local exploit", "client-side exploit"
        ],
        KillChainPhase.INSTALLATION: [
            "backdoor installation", "persistence", "rootkit", "implant",
            "malware installation", "trojan installation", "scheduled task",
            "registry run key", "service installation", "startup folder"
        ],
        KillChainPhase.COMMAND_AND_CONTROL: [
            "c2", "command and control", "beacon", "callback", "dns tunnel",
            "http tunnel", "covert channel", "remote access", "rat",
            "communication with c2", "exfiltration channel"
        ],
        KillChainPhase.ACTIONS_ON_OBJECTIVES: [
            "data exfiltration", "data theft", "ransomware", "encryption",
            "destruction", "wiper", "credential theft", "lateral movement",
            "internal recon", "data collection", "impact", "disruption"
        ]
    }
    
    # Progressão típica da kill chain
    PROGRESSION_MAP = {
        KillChainPhase.RECONNAISSANCE: [KillChainPhase.WEAPONIZATION, KillChainPhase.DELIVERY],
        KillChainPhase.WEAPONIZATION: [KillChainPhase.DELIVERY],
        KillChainPhase.DELIVERY: [KillChainPhase.EXPLOITATION],
        KillChainPhase.EXPLOITATION: [KillChainPhase.INSTALLATION, KillChainPhase.COMMAND_AND_CONTROL],
        KillChainPhase.INSTALLATION: [KillChainPhase.COMMAND_AND_CONTROL],
        KillChainPhase.COMMAND_AND_CONTROL: [KillChainPhase.ACTIONS_ON_OBJECTIVES],
        KillChainPhase.ACTIONS_ON_OBJECTIVES: []
    }
    
    def __init__(self):
        self.phase_scores = {}
        
    async def analyze_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analisa lote de eventos
        """
        tasks = [self.analyze_event(event) for event in events]
        return await asyncio.gather(*tasks)
    
    async def analyze_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Determina fase da Kill Chain para um evento
        """
        text = f"{event.get('title', '')} {event.get('description', '')}".lower()
        
        # Calcula scores para cada fase
        phase_scores = {}
        matched_indicators = {}
        
        for phase, indicators in self.PHASE_INDICATORS.items():
            score = 0
            matched = []
            
            for indicator in indicators:
                if indicator in text:
                    score += 1
                    matched.append(indicator)
                    
            phase_scores[phase] = score
            matched_indicators[phase] = matched
        
        # Determina fase primária
        if max(phase_scores.values()) > 0:
            primary_phase = max(phase_scores, key=phase_scores.get)
            confidence = min(0.95, 0.3 + (phase_scores[primary_phase] * 0.15))
        else:
            # Se não houver match, usa MITRE se disponível
            mitre_tactics = event.get('mitre_tactics', [])
            if mitre_tactics:
                primary_phase = self._map_mitre_to_killchain(mitre_tactics[0])
                confidence = 0.5
            else:
                primary_phase = KillChainPhase.RECONNAISSANCE
                confidence = 0.1
        
        # Determina progressão provável
        progression = self.PROGRESSION_MAP.get(primary_phase, [])
        
        analysis = KillChainAnalysis(
            primary_phase=primary_phase.value,
            confidence=confidence,
            indicators=matched_indicators.get(primary_phase, []),
            progression=[p.value for p in progression]
        )
        
        # Atualiza evento
        event['kill_chain_phase'] = analysis.primary_phase
        event['kill_chain_confidence'] = analysis.confidence
        event['kill_chain_indicators'] = analysis.indicators
        event['kill_chain_progression'] = analysis.progression
        event['kill_chain_complete'] = self._assess_completeness(phase_scores)
        
        return event
    
    def _map_mitre_to_killchain(self, tactic: str) -> KillChainPhase:
        """Mapeia tática MITRE para fase Kill Chain"""
        mapping = {
            "reconnaissance": KillChainPhase.RECONNAISSANCE,
            "resource-development": KillChainPhase.WEAPONIZATION,
            "initial-access": KillChainPhase.DELIVERY,
            "execution": KillChainPhase.EXPLOITATION,
            "persistence": KillChainPhase.INSTALLATION,
            "privilege-escalation": KillChainPhase.EXPLOITATION,
            "defense-evasion": KillChainPhase.INSTALLATION,
            "credential-access": KillChainPhase.EXPLOITATION,
            "discovery": KillChainPhase.INSTALLATION,
            "lateral-movement": KillChainPhase.ACTIONS_ON_OBJECTIVES,
            "collection": KillChainPhase.ACTIONS_ON_OBJECTIVES,
            "command-and-control": KillChainPhase.COMMAND_AND_CONTROL,
            "exfiltration": KillChainPhase.ACTIONS_ON_OBJECTIVES,
            "impact": KillChainPhase.ACTIONS_ON_OBJECTIVES
        }
        return mapping.get(tactic, KillChainPhase.RECONNAISSANCE)
    
    def _assess_completeness(self, phase_scores: Dict[KillChainPhase, int]) -> Dict[str, Any]:
        """Avalia quão completa é a cadeia de ataque detectada"""
        detected_phases = [p.value for p, score in phase_scores.items() if score > 0]
        
        return {
            "detected_phases": detected_phases,
            "completeness_score": len(detected_phases) / len(KillChainPhase),
            "is_full_chain": len(detected_phases) >= 5,
            "gaps": [p.value for p in KillChainPhase if p.value not in detected_phases]
        }
    