import logging
from typing import List, Dict, Any

logger = logging.getLogger("collectors.tourism")

class TourismCollector:
    async def collect_tourism_intel(self) -> List[Dict[str, Any]]:
        logger.info("Collecting tourism intelligence...")
        return [{"source": "tourism", "type": "alert", "data": "sample", "sector": "tourism", "risk_score": 3}]
