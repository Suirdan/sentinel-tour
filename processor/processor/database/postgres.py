"""
Gerenciador PostgreSQL
Gerencia conexões e operações com PostgreSQL para dados estruturados
"""

import asyncpg
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta  # ADICIONAR timedelta AQUI
import json
import logging

from utils.logger import setup_logger

logger = setup_logger("postgres_manager")


class PostgresManager:
    """
    Gerenciador assíncrono de PostgreSQL
    """
    
    def __init__(self):
        self.pool: Optional[asyncpg.Pool] = None
        self.dsn = "postgresql://sentinel:secure_pass@postgres:5432/sentinel_db"
        
    async def connect(self):
        """Estabelece pool de conexões"""
        try:
            self.pool = await asyncpg.create_pool(
                self.dsn,
                min_size=5,
                max_size=20,
                command_timeout=60
            )
            logger.info("PostgreSQL connection pool established")
            
            # Cria tabelas se não existirem
            await self._create_tables()
            
        except Exception as e:
            logger.error(f"PostgreSQL connection error: {e}")
            raise
    
    async def disconnect(self):
        """Fecha pool de conexões"""
        if self.pool:
            await self.pool.close()
            logger.info("PostgreSQL connection pool closed")
    
    async def _create_tables(self):
        """Cria schema do banco de dados"""
        async with self.pool.acquire() as conn:
            # Tabela principal de eventos
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id SERIAL PRIMARY KEY,
                    event_id VARCHAR(255) UNIQUE NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL,
                    collected_at TIMESTAMPTZ DEFAULT NOW(),
                    source VARCHAR(100) NOT NULL,
                    source_type VARCHAR(50),
                    title TEXT NOT NULL,
                    description TEXT,
                    severity VARCHAR(20),
                    confidence FLOAT DEFAULT 0.5,
                    category VARCHAR(50),
                    sector VARCHAR(50),
                    geopolitical_region VARCHAR(50),
                    risk_score FLOAT DEFAULT 0,
                    risk_level VARCHAR(20),
                    apt_group JSONB,
                    mitre_techniques JSONB,
                    kill_chain_phase VARCHAR(50),
                    stride_categories JSONB,
                    ioc_count INTEGER DEFAULT 0,
                    raw_data JSONB,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                )
            """)
            
            # Tabela de IOCs
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS iocs (
                    id SERIAL PRIMARY KEY,
                    value VARCHAR(500) NOT NULL,
                    type VARCHAR(50) NOT NULL,
                    confidence FLOAT,
                    context TEXT,
                    source_event VARCHAR(255),
                    first_seen TIMESTAMPTZ,
                    last_seen TIMESTAMPTZ DEFAULT NOW(),
                    reputation_score FLOAT,
                    times_seen INTEGER DEFAULT 1,
                    UNIQUE(value, type)
                )
            """)
            
            # Tabela de métricas
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS daily_metrics (
                    id SERIAL PRIMARY KEY,
                    date DATE UNIQUE NOT NULL,
                    total_events INTEGER DEFAULT 0,
                    critical_count INTEGER DEFAULT 0,
                    high_count INTEGER DEFAULT 0,
                    apt_related INTEGER DEFAULT 0,
                    top_sectors JSONB,
                    top_countries JSONB,
                    avg_risk_score FLOAT
                )
            """)
            
            # Índices
            await conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_sector ON security_events(sector);
                CREATE INDEX IF NOT EXISTS idx_events_risk ON security_events(risk_score);
                CREATE INDEX IF NOT EXISTS idx_events_apt ON security_events((apt_group->>'name'));
                CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
            """)
            
            logger.info("Database tables created/verified")
    
    async def insert_events(self, events: List[Dict[str, Any]]):
        """
        Insere eventos no banco de dados
        """
        if not events:
            return
            
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                for event in events:
                    try:
                        await conn.execute("""
                            INSERT INTO security_events (
                                event_id, timestamp, source, source_type, title,
                                description, severity, confidence, category, sector,
                                geopolitical_region, risk_score, risk_level, apt_group,
                                mitre_techniques, kill_chain_phase, stride_categories,
                                ioc_count, raw_data
                            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
                            ON CONFLICT (event_id) DO UPDATE SET
                                risk_score = EXCLUDED.risk_score,
                                apt_group = EXCLUDED.apt_group,
                                last_seen = NOW()
                        """,
                            event['event_id'],
                            event['timestamp'],
                            event['source'],
                            event['source_type'],
                            event['title'],
                            event['description'],
                            event.get('severity'),
                            event.get('confidence'),
                            event.get('category'),
                            event.get('sector'),
                            event.get('geopolitical_region'),
                            event.get('risk_score'),
                            event.get('risk_level'),
                            json.dumps(event.get('apt_group')) if event.get('apt_group') else None,
                            json.dumps(event.get('mitre_techniques')) if event.get('mitre_techniques') else None,
                            event.get('kill_chain_phase'),
                            json.dumps(event.get('stride_categories')) if event.get('stride_categories') else None,
                            len(event.get('ioc_list', [])),
                            json.dumps(event.get('raw_data'))
                        )
                        
                        # Insere IOCs relacionados
                        await self._insert_iocs(conn, event)
                        
                    except Exception as e:
                        logger.error(f"Error inserting event {event.get('event_id')}: {e}")
                        continue  # Continua com próximo evento em caso de erro
    
    async def _insert_iocs(self, conn: asyncpg.Connection, event: Dict[str, Any]):
        """Insere IOCs do evento"""
        iocs = event.get('ioc_list', [])
        event_id = event['event_id']
        
        for ioc in iocs:
            try:
                await conn.execute("""
                    INSERT INTO iocs (value, type, confidence, context, source_event, first_seen)
                    VALUES ($1, $2, $3, $4, $5, $6)
                    ON CONFLICT (value, type) DO UPDATE SET
                        last_seen = NOW(),
                        times_seen = iocs.times_seen + 1,
                        confidence = GREATEST(iocs.confidence, EXCLUDED.confidence)
                """,
                    ioc.get('value'),
                    ioc.get('type'),
                    ioc.get('confidence'),
                    ioc.get('context', '')[:500],
                    event_id,
                    event.get('timestamp')
                )
            except Exception as e:
                logger.error(f"Error inserting IOC: {e}")
                continue
    
    async def get_recent_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Retorna eventos recentes"""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT * FROM security_events
                ORDER BY timestamp DESC
                LIMIT $1
            """, limit)
            
            return [dict(row) for row in rows]
    
    async def get_events_by_sector(self, sector: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Retorna eventos por setor"""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT * FROM security_events
                WHERE sector = $1
                ORDER BY risk_score DESC, timestamp DESC
                LIMIT $2
            """, sector, limit)
            
            return [dict(row) for row in rows]
    
    async def get_high_risk_events(self, min_score: float = 7.0) -> List[Dict[str, Any]]:
        """Retorna eventos de alto risco"""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT * FROM security_events
                WHERE risk_score >= $1
                ORDER BY risk_score DESC, timestamp DESC
            """, min_score)
            
            return [dict(row) for row in rows]
    
    async def archive_old_events(self, days: int = 90):
        """Arquiva eventos antigos"""
        cutoff_date = datetime.utcnow() - timedelta(days=days)
        
        async with self.pool.acquire() as conn:
            # Move para tabela de arquivo (simplificado - em produção, mover para cold storage)
            result = await conn.execute("""
                DELETE FROM security_events
                WHERE timestamp < $1
            """, cutoff_date)
            
            logger.info(f"Archived/deleted events older than {days} days")
    
    async def get_statistics(self) -> Dict[str, Any]:
        """Retorna estatísticas do banco"""
        async with self.pool.acquire() as conn:
            # Total de eventos
            total = await conn.fetchval("SELECT COUNT(*) FROM security_events")
            
            # Por severidade
            severity_counts = await conn.fetch("""
                SELECT severity, COUNT(*) as count
                FROM security_events
                GROUP BY severity
            """)
            
            # Por setor
            sector_counts = await conn.fetch("""
                SELECT sector, COUNT(*) as count
                FROM security_events
                GROUP BY sector
                ORDER BY count DESC
            """)
            
            # Eventos APT
            apt_count = await conn.fetchval("""
                SELECT COUNT(*) FROM security_events
                WHERE apt_group IS NOT NULL
            """)
            
            return {
                "total_events": total,
                "by_severity": {row['severity']: row['count'] for row in severity_counts},
                "by_sector": {row['sector']: row['count'] for row in sector_counts},
                "apt_related": apt_count
            }