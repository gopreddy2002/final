import logging
from typing import Any, Dict

import httpx

from core.config import settings

logger = logging.getLogger(__name__)


class CensysService:
    async def search_ip(self, ip: str) -> Dict[str, Any]:
        if not settings.CENSYS_API_ID or not settings.CENSYS_API_SECRET:
            return self._unavailable(ip, "API credentials unavailable")
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"https://search.censys.io/api/v2/hosts/{ip}",
                    auth=(settings.CENSYS_API_ID, settings.CENSYS_API_SECRET),
                )
            if response.status_code == 404:
                return {"ip": ip, "status": "not_found", "raw": None}
            if response.status_code != 200:
                return self._unavailable(ip, f"HTTP {response.status_code}")
            data = response.json()
            return {"ip": ip, "status": "success", "raw": data, "result": data.get("result", {})}
        except Exception as exc:
            logger.warning("Censys lookup failed for %s: %s", ip, exc)
            return self._unavailable(ip, str(exc))

    @staticmethod
    def _unavailable(ip: str, message: str) -> Dict[str, Any]:
        return {"ip": ip, "status": "unavailable", "raw": None, "message": message}


censys_service = CensysService()
