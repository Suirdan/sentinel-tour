"""
Gerenciador Elasticsearch
Gerencia índices e buscas para IOCs e full-text search
"""

from elasticsearch import AsyncElasticsearch
from typing import List, Dict, Any, Optional
from datetime import datetime
import logging

from utils.logger import setup_logger

logger = setup_logger("elastic_manager")


class ElasticManager:
    """
    Gerenciador assíncrono de Elasticsearch
    """
    
    def __init__(self):
        self.client: Optional[AsyncElasticsearch] = None
        self.hosts = ["http://elasticsearch:9200"]
        self.index_prefix = "sentinel"
        
    async def connect(self):
        """Estabelece conexão com Elasticsearch"""
        try:
            self.client = AsyncElasticsearch(hosts=self.hosts)
            
            # Verifica conexão
            if await self.client.ping():
                logger.info("Elasticsearch connection established")
                await self._setup_indices()
            else:
                raise Exception("Could not ping Elasticsearch")
                
        except Exception as e:
            logger.error(f"Elasticsearch connection error: {e}")
            raise
    
    async def disconnect(self):
        """Fecha conexão"""
        if self.client:
            await self.client.close()
            logger.info("Elasticsearch connection closed")
    
    async def _setup_indices(self):
        """Configura índices e mappings"""
        indices = ["events", "iocs", "threats"]
        
        for idx in indices:
            index_name = f"{self.index_prefix}-{idx}"
            
            # Verifica se índice existe
            exists = await self.client.indices.exists(index=index_name)
            
            if not exists:
                # Cria índice com mapping
                await self.client.indices.create(
                    index=index_name,
                    body={
                        "settings": {
                            "number_of_shards": 3,
                            "number_of_replicas": 1
                        },
                        "mappings": {
                            "properties": {
                                "timestamp": {"type": "date"},
                                "risk_score": {"type": "float"},
                                "title": {
                                    "type": "text",
                                    "analyzer": "standard"
                                },
                                "description": {
                                    "type": "text",
                                    "analyzer": "standard"
                                },
                                "sector": {"type": "keyword"},
                                "country": {"type": "keyword"},
                                "ioc_value": {"type": "keyword"},
                                "ioc_type": {"type": "keyword"}
                            }
                        }
                    }
                )
                logger.info(f"Created index: {index_name}")
    
    async def index_events(self, events: List[Dict[str, Any]]):
        """Indexa eventos no Elasticsearch"""
        if not events:
            return
            
        actions = []
        for event in events:
            doc = {
                "_index": f"{self.index_prefix}-events",
                "_id": event['event_id'],
                "_source": {
                    "event_id": event['event_id'],
                    "timestamp": event['timestamp'],
                    "title": event['title'],
                    "description": event['description'],
                    "severity": event.get('severity'),
                    "risk_score": event.get('risk_score'),
                    "risk_level": event.get('risk_level'),
                    "sector": event.get('sector'),
                    "country": event.get('geopolitical_region'),
                    "apt_group": event.get('apt_group', {}).get('name') if event.get('apt_group') else None,
                    "kill_chain_phase": event.get('kill_chain_phase'),
                    "mitre_techniques": [t.get('technique_id') for t in event.get('mitre_techniques', [])],
                    "iocs": [ioc.get('value') for ioc in event.get('ioc_list', [])]
                }
            }
            actions.append(doc)
        
        # Bulk index
        try:
            from elasticsearch.helpers import async_bulk
            success, errors = await async_bulk(self.client, actions)
            logger.info(f"Indexed {success} events to Elasticsearch")
        except Exception as e:
            logger.error(f"Error bulk indexing: {e}")
    
    async def search_iocs(self, ioc_value: str) -> List[Dict[str, Any]]:
        """Busca eventos por IOC"""
        query = {
            "query": {
                "term": {
                    "iocs": ioc_value
                }
            }
        }
        
        result = await self.client.search(
            index=f"{self.index_prefix}-events",
            body=query
        )
        
        return [hit['_source'] for hit in result['hits']['hits']]
    
    async def search_by_text(self, text: str, size: int = 50) -> List[Dict[str, Any]]:
        """Busca full-text"""
        query = {
            "query": {
                "multi_match": {
                    "query": text,
                    "fields": ["title^3", "description", "sector", "apt_group"]
                }
            },
            "sort": [
                {"risk_score": {"order": "desc"}},
                {"timestamp": {"order": "desc"}}
            ],
            "size": size
        }
        
        result = await self.client.search(
            index=f"{self.index_prefix}-events",
            body=query
        )
        
        return [hit['_source'] for hit in result['hits']['hits']]
    
    async def get_high_risk(self, min_score: float = 7.0, size: int = 100):
        """Retorna eventos de alto risco"""
        query = {
            "query": {
                "range": {
                    "risk_score": {
                        "gte": min_score
                    }
                }
            },
            "sort": [
                {"risk_score": {"order": "desc"}}
            ],
            "size": size
        }
        
        result = await self.client.search(
            index=f"{self.index_prefix}-events",
            body=query
        )
        
        return [hit['_source'] for hit in result['hits']['hits']]
    
    async def optimize_indices(self):
        """Otimiza índices antigos"""
        # Força merge de segments
        for idx in ["events", "iocs", "threats"]:
            index_name = f"{self.index_prefix}-{idx}"
            try:
                await self.client.indices.forcemerge(index=index_name)
            except Exception as e:
                logger.error(f"Error optimizing {index_name}: {e}")