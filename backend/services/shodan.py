import logging
from typing import Any, Dict

import httpx

from core.config import settings

logger = logging.getLogger(__name__)


class ShodanService:
    async def lookup_ip(self, ip: str) -> Dict[str, Any]:
        if not settings.SHODAN_API_KEY:
            return {"ip": ip, "status": "unavailable", "message": "API key unavailable"}
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"https://api.shodan.io/shodan/host/{ip}",
                    params={"key": settings.SHODAN_API_KEY},
                )
            if response.status_code == 404:
                return {"ip": ip, "status": "not_found", "raw": None}
            if response.status_code != 200:
                return {"ip": ip, "status": "unavailable", "message": f"HTTP {response.status_code}"}
            data = response.json()
            return {"ip": ip, "status": "success", "raw": data}
        except Exception as exc:
            logger.warning("Shodan lookup failed for %s: %s", ip, exc)
            return {"ip": ip, "status": "unavailable", "message": str(exc)}


shodan_service = ShodanService()
