import logging
from typing import List, Dict, Any

logger = logging.getLogger("collectors.transport")

class TransportCollector:
    async def collect_transport_data(self) -> List[Dict[str, Any]]:
        logger.info("Collecting transport data...")
        return [{"source": "transport", "type": "incident", "data": "sample", "sector": "transport", "risk_score": 4}]
