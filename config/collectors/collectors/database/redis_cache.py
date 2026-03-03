"""
Gerenciador Redis Cache
Cache de alta velocidade para dados em tempo real
"""

import redis.asyncio as redis
from typing import List, Dict, Any, Optional
import json
import logging

from utils.logger import setup_logger

logger = setup_logger("redis_cache")


class RedisCache:
    """
    Gerenciador assíncrono de Redis
    """
    
    def __init__(self):
        self.client: Optional[redis.Redis] = None
        self.host = "redis"
        self.port = 6379
        self.db = 0
        
    async def connect(self):
        """Estabelece conexão com Redis"""
        try:
            self.client = redis.Redis(
                host=self.host,
                port=self.port,
                db=self.db,
                decode_responses=True
            )
            
            # Testa conexão
            await self.client.ping()
            logger.info("Redis connection established")
            
        except Exception as e:
            logger.error(f"Redis connection error: {e}")
            raise
    
    async def disconnect(self):
        """Fecha conexão"""
        if self.client:
            await self.client.close()
            logger.info("Redis connection closed")
    
    async def cache_recent_events(self, events: List[Dict[str, Any]], ttl: int = 3600):
        """Cache de eventos recentes"""
        if not events:
            return
            
        # Mantém apenas os 100 mais recentes
        recent_events = events[:100]
        
        key = "sentinel:events:recent"
        value = json.dumps(recent_events, default=str)
        
        await self.client.setex(key, ttl, value)
        logger.debug(f"Cached {len(recent_events)} recent events")
    
    async def get_recent_events(self) -> List[Dict[str, Any]]:
        """Retorna eventos recentes do cache"""
        key = "sentinel:events:recent"
        data = await self.client.get(key)
        
        if data:
            return json.loads(data)
        return []
    
    async def set_json(self, key: str, value: Any, ttl: int = 3600):
        """Armazena objeto JSON"""
        json_value = json.dumps(value, default=str)
        await self.client.setex(key, ttl, json_value)
    
    async def get_json(self, key: str) -> Optional[Any]:
        """Recupera objeto JSON"""
        data = await self.client.get(key)
        if data:
            return json.loads(data)
        return None
    
    async def increment_counter(self, key: str, amount: int = 1):
        """Incrementa contador"""
        return await self.client.incrby(key, amount)
    
    async def get_counter(self, key: str) -> int:
        """Retorna valor do contador"""
        value = await self.client.get(key)
        return int(value) if value else 0
    
    async def add_to_set(self, key: str, *members):
        """Adiciona membros a um set"""
        await self.client.sadd(key, *members)
    
    async def get_set_members(self, key: str) -> set:
        """Retorna membros de um set"""
        members = await self.client.smembers(key)
        return members
    
    async def publish(self, channel: str, message: str):
        """Publica mensagem em canal Pub/Sub"""
        await self.client.publish(channel, message)
    
    async def cache_ioc_reputation(self, ioc: str, reputation: Dict[str, Any], ttl: int = 86400):
        """Cache de reputação de IOC"""
        key = f"sentinel:ioc:{ioc}"
        await self.set_json(key, reputation, ttl)
    
    async def get_ioc_reputation(self, ioc: str) -> Optional[Dict[str, Any]]:
        """Retorna reputação de IOC do cache"""
        key = f"sentinel:ioc:{ioc}"
        return await self.get_json(key)