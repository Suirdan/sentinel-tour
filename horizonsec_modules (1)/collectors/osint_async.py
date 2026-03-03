import logging
from typing import List, Dict, Any

logger = logging.getLogger("collectors.osint")

class OSINTCollector:
    async def collect_all(self) -> List[Dict[str, Any]]:
        logger.info("Collecting OSINT data...")
        return [{"source": "osint", "type": "threat", "data": "sample", "sector": "general", "risk_score": 5}]
