import logging
from typing import List, Dict, Any

logger = logging.getLogger("collectors.cyber")

class CyberThreatCollector:
    async def collect_threats(self) -> List[Dict[str, Any]]:
        logger.info("Collecting cyber threat data...")
        return [{"source": "cyber", "type": "malware", "data": "sample", "sector": "tech", "risk_score": 7}]
