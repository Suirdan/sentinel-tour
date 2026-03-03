"""
Correlacionador MITRE ATT&CK
Mapeia eventos para táticas e técnicas do framework MITRE
"""

import asyncio
import json
import re
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass
from datetime import datetime
import logging

from utils.logger import setup_logger

logger = setup_logger("mitre_correlator")


@dataclass
class MITREMapping:
    """Mapeamento MITRE ATT&CK"""
    technique_id: str
    technique_name: str
    tactic: str
    confidence: float
    context: str


class MITRECorrelator:
    """
    Correlaciona eventos com técnicas MITRE ATT&CK
    """
    
    def __init__(self):
        self.techniques_db = self._load_techniques()
        self.tactics_order = [
            "reconnaissance", "resource-development", "initial-access",
            "execution", "persistence", "privilege-escalation", "defense-evasion",
            "credential-access", "discovery", "lateral-movement", "collection",
            "command-and-control", "exfiltration", "impact"
        ]
        
    def _load_techniques(self) -> Dict[str, Any]:
        """
        Carrega base de técnicas MITRE ATT&CK
        Em produção, carregar de arquivo JSON ou API
        """
        # Subset representativo das técnicas mais comuns
        return {
            # Initial Access
            "T1566": {
                "name": "Phishing",
                "tactic": "initial-access",
                "keywords": ["phishing", "spear-phishing", "email attachment", "malicious link", "credential harvesting"]
            },
            "T1190": {
                "name": "Exploit Public-Facing Application",
                "tactic": "initial-access",
                "keywords": ["web exploit", "sql injection", "rce", "remote code execution", "vulnerability exploitation"]
            },
            "T1133": {
                "name": "External Remote Services",
                "tactic": "initial-access",
                "keywords": ["vpn", "rdp", "ssh", "remote access", "external service"]
            },
            # Execution
            "T1059": {
                "name": "Command and Scripting Interpreter",
                "tactic": "execution",
                "keywords": ["powershell", "cmd", "bash", "python", "script execution", "command line"]
            },
            "T1203": {
                "name": "Exploitation for Client Execution",
                "tactic": "execution",
                "keywords": ["client exploit", "browser exploit", "office exploit", "pdf exploit"]
            },
            # Persistence
            "T1053": {
                "name": "Scheduled Task/Job",
                "tactic": "persistence",
                "keywords": ["scheduled task", "cron job", "at job", "task scheduler"]
            },
            "T1547": {
                "name": "Boot or Logon Autostart Execution",
                "tactic": "persistence",
                "keywords": ["registry run keys", "startup folder", "boot execute", "logon script"]
            },
            # Defense Evasion
            "T1070": {
                "name": "Indicator Removal on Host",
                "tactic": "defense-evasion",
                "keywords": ["log clearing", "event log", "history deletion", "cover tracks"]
            },
            "T1055": {
                "name": "Process Injection",
                "tactic": "defense-evasion",
                "keywords": ["dll injection", "process hollowing", "process doppelganging", "code injection"]
            },
            # Credential Access
            "T1003": {
                "name": "OS Credential Dumping",
                "tactic": "credential-access",
                "keywords": ["lsass", "sam", "ntds", "credential dumping", "mimikatz", "hash dump"]
            },
            "T1110": {
                "name": "Brute Force",
                "tactic": "credential-access",
                "keywords": ["brute force", "password spray", "credential stuffing", "dictionary attack"]
            },
            # Discovery
            "T1083": {
                "name": "File and Directory Discovery",
                "tactic": "discovery",
                "keywords": ["file listing", "directory enumeration", "file discovery"]
            },
            "T1087": {
                "name": "Account Discovery",
                "tactic": "discovery",
                "keywords": ["user enumeration", "account listing", "local accounts", "domain accounts"]
            },
            # Lateral Movement
            "T1021": {
                "name": "Remote Services",
                "tactic": "lateral-movement",
                "keywords": ["rdp", "ssh", "smb", "psexec", "remote desktop", "remote service"]
            },
            # Collection
            "T1005": {
                "name": "Data from Local System",
                "tactic": "collection",
                "keywords": ["data collection", "file collection", "sensitive data", "local files"]
            },
            # C2
            "T1071": {
                "name": "Application Layer Protocol",
                "tactic": "command-and-control",
                "keywords": ["http c2", "https c2", "dns c2", "application protocol", "covert channel"]
            },
            "T1573": {
                "name": "Encrypted Channel",
                "tactic": "command-and-control",
                "keywords": ["encrypted c2", "ssl", "tls", "https beacon", "encrypted communication"]
            },
            # Exfiltration
            "T1041": {
                "name": "Exfiltration Over C2 Channel",
                "tactic": "exfiltration",
                "keywords": ["data exfiltration", "c2 exfil", "data theft", "information theft"]
            },
            # Impact
            "T1486": {
                "name": "Data Encrypted for Impact",
                "tactic": "impact",
                "keywords": ["ransomware", "encryption", "data encrypted", "file encryption", "ransom"]
            },
            "T1499": {
                "name": "Endpoint Denial of Service",
                "tactic": "impact",
                "keywords": ["dos", "ddos", "denial of service", "system crash", "resource exhaustion"]
            }
        }
    
    async def correlate_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Correlaciona lote de eventos com MITRE ATT&CK
        """
        tasks = [self.correlate_event(event) for event in events]
        results = await asyncio.gather(*tasks)
        return results
    
    async def correlate_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Correlaciona evento com técnicas MITRE ATT&CK
        """
        text_to_analyze = f"{event.get('title', '')} {event.get('description', '')}"
        text_lower = text_to_analyze.lower()
        
        mappings = []
        
        # Correlação por keywords
        for tech_id, tech_data in self.techniques_db.items():
            score = 0
            matched_keywords = []
            
            for keyword in tech_data['keywords']:
                if keyword in text_lower:
                    score += 1
                    matched_keywords.append(keyword)
                    
            if score > 0:
                confidence = min(0.95, 0.4 + (score * 0.15))
                
                mapping = MITREMapping(
                    technique_id=tech_id,
                    technique_name=tech_data['name'],
                    tactic=tech_data['tactic'],
                    confidence=confidence,
                    context=f"Keywords matched: {', '.join(matched_keywords[:3])}"
                )
                mappings.append(mapping)
        
        # Ordena por confiança
        mappings.sort(key=lambda x: x.confidence, reverse=True)
        
        # Mantém apenas top mappings
        top_mappings = mappings[:5]
        
        # Atualiza evento
        event['mitre_techniques'] = [m.__dict__ for m in top_mappings]
        event['mitre_tactics'] = list(set(m.tactic for m in top_mappings))
        event['mitre_correlation_count'] = len(top_mappings)
        
        # Determina fase da kill chain baseado nas táticas
        if top_mappings:
            event['inferred_kill_chain'] = self._map_to_kill_chain(top_mappings[0].tactic)
        
        return event
    
    def _map_to_kill_chain(self, tactic: str) -> str:
        """
        Mapeia tática MITRE para fase da Cyber Kill Chain
        """
        kill_chain_mapping = {
            "reconnaissance": "reconnaissance",
            "resource-development": "weaponization",
            "initial-access": "delivery",
            "execution": "exploitation",
            "persistence": "installation",
            "privilege-escalation": "exploitation",
            "defense-evasion": "installation",
            "credential-access": "exploitation",
            "discovery": "installation",
            "lateral-movement": "installation",
            "collection": "actions-on-objectives",
            "command-and-control": "command-and-control",
            "exfiltration": "actions-on-objectives",
            "impact": "actions-on-objectives"
        }
        return kill_chain_mapping.get(tactic, "unknown")
    
    def get_technique_details(self, technique_id: str) -> Optional[Dict[str, Any]]:
        """Retorna detalhes de uma técnica específica"""
        return self.techniques_db.get(technique_id)
    
    def get_tactics_for_event(self, event: Dict[str, Any]) -> List[str]:
        """Retorna táticas identificadas no evento"""
        return event.get('mitre_tactics', [])
    