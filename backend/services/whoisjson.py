import logging
from typing import Dict, Any

logger = logging.getLogger(__name__)

class WhoisJsonService:
    def __init__(self):
        self.api_key = None
        self.base_url = ""

    async def get_domain_data(self, domain: str) -> Dict[str, Any]:
        """
        Simulates fetching comprehensive WHOIS/DNS data from WhoisJSON.
        Handles both Domains and IPs.
        """
        return self._unavailable("WhoisJSON provider is not configured")

    def _unavailable(self, message: str) -> Dict[str, Any]:
        return {"status": "unavailable", "message": message,
                "registrar_metadata": {}, "registry_dates": {}, "epp_status": [],
                "contacts": {}, "dns_records": {}, "ssl_tls_state": {},
                "active_subdomains": [], "availability": None,
                "reverse_whois_count": None}

whoisjson_service = WhoisJsonService()
