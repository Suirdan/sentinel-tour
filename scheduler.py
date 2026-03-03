"""
Sentinel Tour - Scheduler Module
Orquestra a coleta e processamento de dados a cada 30 minutos
"""

import asyncio
import logging
import signal
import sys
from datetime import datetime
from typing import List, Dict, Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.events import EVENT_JOB_EXECUTED, EVENT_JOB_ERROR

# Import collectors
from collectors.osint_async import OSINTCollector
from collectors.cyber import CyberThreatCollector
from collectors.transport import TransportCollector
from collectors.tourism import TourismCollector

# Import processors
from processor.normalizer import DataNormalizer
from processor.ioc_extractor import IOCExtractor
from processor.mitre_correlation import MITRECorrelator
from processor.killchain import KillChainAnalyzer
from processor.threat_modeling import STRIDEAnalyzer
from processor.apt_detection import APTDetector
from processor.risk_scoring import RiskScorer

# Import database handlers
from database.postgres import PostgresManager
from database.elastic import ElasticManager
from database.redis_cache import RedisCache

# Import utils
from utils.logger import setup_logger
from utils.config_loader import load_config

logger = setup_logger("scheduler")


class SentinelOrchestrator:
    """
    Orquestrador principal do Sentinel Tour.
    Gerencia o pipeline completo de coleta, processamento e armazenamento.
    """
    
    def __init__(self):
        self.config = load_config()
        self.scheduler = AsyncIOScheduler()
        
        # Initialize components
        self.osint_collector = OSINTCollector()
        self.cyber_collector = CyberThreatCollector()
        self.transport_collector = TransportCollector()
        self.tourism_collector = TourismCollector()
        
        self.normalizer = DataNormalizer()
        self.ioc_extractor = IOCExtractor()
        self.mitre_correlator = MITRECorrelator()
        self.killchain_analyzer = KillChainAnalyzer()
        self.stride_analyzer = STRIDEAnalyzer()
        self.apt_detector = APTDetector()
        self.risk_scorer = RiskScorer()
        
        self.pg_manager = PostgresManager()
        self.es_manager = ElasticManager()
        self.redis_cache = RedisCache()
        
        self.running = False
        
    async def initialize(self):
        """Inicializa conexões com bancos de dados"""
        logger.info("Initializing Sentinel Tour Orchestrator...")
        
        await self.pg_manager.connect()
        await self.es_manager.connect()
        await self.redis_cache.connect()
        
        # Setup APScheduler
        self.scheduler.add_listener(
            self._job_listener,
            EVENT_JOB_EXECUTED | EVENT_JOB_ERROR
        )
        
        logger.info("Initialization complete")
        
    async def shutdown(self):
        """Encerra conexões graciosamente"""
        logger.info("Shutting down Sentinel Tour...")
        self.running = False
        
        self.scheduler.shutdown(wait=False)
        
        await self.pg_manager.disconnect()
        await self.es_manager.disconnect()
        await self.redis_cache.disconnect()
        
        logger.info("Shutdown complete")
        
    def _job_listener(self, event):
        """Listener para eventos de jobs"""
        if event.exception:
            logger.error(f"Job {event.job_id} crashed: {event.exception}")
        else:
            logger.info(f"Job {event.job_id} executed successfully")
            
    async def collect_all_sources(self) -> List[Dict[str, Any]]:
        """
        Coleta dados de todas as fontes de forma assíncrona e paralela
        """
        logger.info("Starting data collection from all sources...")
        
        tasks = [
            self.osint_collector.collect_all(),
            self.cyber_collector.collect_threats(),
            self.transport_collector.collect_transport_data(),
            self.tourism_collector.collect_tourism_intel()
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        all_data = []
        for i, result in enumerate(results):
            source_name = ["OSINT", "Cyber", "Transport", "Tourism"][i]
            
            if isinstance(result, Exception):
                logger.error(f"Error collecting from {source_name}: {result}")
                continue
                
            logger.info(f"Collected {len(result)} items from {source_name}")
            all_data.extend(result)
            
        return all_data
    
    async def process_pipeline(self, raw_data: List[Dict[str, Any]]):
        """
        Pipeline completo de processamento de dados
        """
        logger.info(f"Processing {len(raw_data)} raw events...")
        
        # Step 1: Normalização
        normalized = await self.normalizer.normalize_batch(raw_data)
        logger.info(f"Normalized {len(normalized)} events")
        
        # Step 2: Extração de IOCs
        events_with_iocs = await self.ioc_extractor.extract_batch(normalized)
        
        # Step 3: Correlação MITRE ATT&CK
        events_with_mitre = await self.mitre_correlator.correlate_batch(events_with_iocs)
        
        # Step 4: Análise Kill Chain
        events_with_killchain = await self.killchain_analyzer.analyze_batch(events_with_mitre)
        
        # Step 5: Modelagem STRIDE
        events_with_stride = await self.stride_analyzer.analyze_batch(events_with_killchain)
        
        # Step 6: Detecção de APT
        events_with_apt = await self.apt_detector.detect_batch(events_with_stride)
        
        # Step 7: Scoring de Risco
        final_events = await self.risk_scorer.score_batch(events_with_apt)
        
        return final_events
    
    async def store_events(self, events: List[Dict[str, Any]]):
        """
        Armazena eventos processados nos bancos de dados
        """
        if not events:
            logger.warning("No events to store")
            return
            
        logger.info(f"Storing {len(events)} processed events...")
        
        # PostgreSQL - dados estruturados
        await self.pg_manager.insert_events(events)
        
        # Elasticsearch - busca de IOCs e full-text
        await self.es_manager.index_events(events)
        
        # Redis - cache de alta velocidade para últimos eventos
        await self.redis_cache.cache_recent_events(events)
        
        logger.info("Storage complete")
        
    async def full_pipeline(self):
        """
        Executa o pipeline completo: coleta -> processamento -> armazenamento
        """
        start_time = datetime.utcnow()
        logger.info(f"=== Starting Pipeline Cycle at {start_time} ===")
        
        try:
            # Coleta
            raw_data = await self.collect_all_sources()
            
            if not raw_data:
                logger.warning("No data collected in this cycle")
                return
                
            # Processamento
            processed_events = await self.process_pipeline(raw_data)
            
            # Armazenamento
            await self.store_events(processed_events)
            
            # Atualiza cache de métricas
            await self._update_metrics_cache(processed_events)
            
            duration = (datetime.utcnow() - start_time).total_seconds()
            logger.info(f"=== Pipeline Cycle Completed in {duration:.2f}s ===")
            
        except Exception as e:
            logger.error(f"Pipeline cycle failed: {e}", exc_info=True)
            
    async def _update_metrics_cache(self, events: List[Dict[str, Any]]):
        """Atualiza métricas agregadas no Redis para o dashboard"""
        metrics = {
            "total_events": len(events),
            "critical_count": sum(1 for e in events if e.get("risk_score", 0) >= 9),
            "high_count": sum(1 for e in events if 7 <= e.get("risk_score", 0) < 9),
            "apt_related": sum(1 for e in events if e.get("apt_group")),
            "last_update": datetime.utcnow().isoformat(),
            "sectors_affected": list(set(e.get("sector") for e in events if e.get("sector")))
        }
        
        await self.redis_cache.set_json("sentinel:metrics:latest", metrics, ttl=3600)
        
    def setup_schedule(self):
        """Configura o agendamento de jobs"""
        interval = self.config.scheduler.interval_minutes
        
        self.scheduler.add_job(
            func=self.full_pipeline,
            trigger=IntervalTrigger(minutes=interval),
            id="full_pipeline",
            name="Complete CTI Pipeline",
            replace_existing=True,
            max_instances=self.config.scheduler.max_instances,
            misfire_grace_time=self.config.scheduler.misfire_grace_time
        )
        
        # Job adicional para limpeza de dados antigos (diário)
        self.scheduler.add_job(
            func=self._cleanup_old_data,
            trigger="cron",
            hour=2,
            minute=0,
            id="cleanup",
            name="Data Cleanup"
        )
        
        logger.info(f"Scheduler configured: Pipeline every {interval} minutes")
        
    async def _cleanup_old_data(self):
        """Remove dados antigos para otimização"""
        logger.info("Running data cleanup...")
        await self.pg_manager.archive_old_events(days=90)
        await self.es_manager.optimize_indices()
        
    async def run(self):
        """Executa o orquestrador"""
        await self.initialize()
        self.setup_schedule()
        
        self.scheduler.start()
        self.running = True
        
        logger.info("Sentinel Tour is running. Press Ctrl+C to exit.")
        
        # Mantém o programa rodando
        try:
            while self.running:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass
        finally:
            await self.shutdown()


def signal_handler(signum, frame):
    """Handler para sinais de sistema"""
    logger.info(f"Received signal {signum}")
    sys.exit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    orchestrator = SentinelOrchestrator()
    
    try:
        asyncio.run(orchestrator.run())
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
    except Exception as e:
        logger.critical(f"Fatal error: {e}", exc_info=True)
        sys.exit(1)
        """
Sentinel Tour - Scheduler Module
Orquestra a coleta e processamento de dados a cada 30 minutos
"""

import asyncio
import logging
import signal
import sys
from datetime import datetime, timedelta  # ADICIONAR timedelta AQUI
from typing import List, Dict, Any
