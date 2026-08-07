import logging
from typing import Any, Dict

import httpx

from core.config import settings

logger = logging.getLogger(__name__)


class ThreatFoxService:
    url = "https://threatfox-api.abuse.ch/api/v1/"

    async def search_ip(self, ip: str) -> Dict[str, Any]:
        if not settings.THREATFOX_API_KEY:
            return self._unavailable(ip, "API key unavailable")
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(
                    self.url,
                    headers={"Auth-Key": settings.THREATFOX_API_KEY},
                    json={"query": "search_ioc", "search_term": ip},
                )
            if response.status_code != 200:
                return self._unavailable(ip, f"HTTP {response.status_code}")
            data = response.json()
            if data.get("query_status") not in ("ok", "no_result"):
                return self._unavailable(ip, data.get("query_status", "query failed"))
            return {"ip": ip, "status": "success", "results": data.get("data") or [], "raw": data}
        except Exception as exc:
            logger.warning("ThreatFox lookup failed for %s: %s", ip, exc)
            return self._unavailable(ip, str(exc))

    @staticmethod
    def _unavailable(ip: str, message: str) -> Dict[str, Any]:
        return {"ip": ip, "status": "unavailable", "results": [], "message": message}


threatfox_service = ThreatFoxService()
