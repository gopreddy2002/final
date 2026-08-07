import socket
import ssl
import logging
from typing import Dict, Any, List
import dns.resolver
import whois
from datetime import datetime
import asyncio

logger = logging.getLogger(__name__)

class OSINTService:
    async def get_dns_records(self, domain: str) -> Dict[str, List[str]]:
        results = {"A": [], "MX": [], "TXT": [], "NS": []}
        had_response = False
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2.0
        resolver.lifetime = 2.0

        for rtype in results.keys():
            try:
                answers = resolver.resolve(domain, rtype)
                had_response = True
                for rdata in answers:
                    results[rtype].append(str(rdata))
            except Exception as e:
                # Silently skip missing records
                pass
        results["status"] = "success" if had_response else "unavailable"
        if not had_response:
            results["message"] = "No DNS records could be resolved"
        return results

    async def get_whois_data(self, domain: str) -> Dict[str, Any]:
        try:
            # Run whois in a thread with a 5 second timeout to prevent event loop blocking
            w = await asyncio.wait_for(asyncio.to_thread(whois.whois, domain), timeout=5.0)
            
            # WHOIS libraries often return lists of dates or registrars
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            
            expiration_date = w.expiration_date
            if isinstance(expiration_date, list):
                expiration_date = expiration_date[0]

            return {
                "registrar": w.registrar,
                "creation_date": creation_date.strftime("%Y-%m-%d") if isinstance(creation_date, datetime) else str(creation_date or ""),
                "expiration_date": expiration_date.strftime("%Y-%m-%d") if isinstance(expiration_date, datetime) else str(expiration_date or ""),
                "registrant_org": w.org,
                "status": "success"
            }
        except Exception as e:
            logger.warning(f"WHOIS query failed for {domain}: {e}")
            return {
                "registrar": None, "creation_date": None, "expiration_date": None,
                "registrant_org": None, "status": "unavailable", "message": str(e)
            }

    async def get_ssl_metadata(self, host: str, port: int = 443) -> Dict[str, Any]:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        try:
            # Set socket timeout to prevent long hangs
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.5)
            
            sslsock = context.wrap_socket(sock, server_hostname=host)
            sslsock.connect((host, port))
            cert = sslsock.getpeercert(binary_form=False)
            
            issuer = {}
            for rd in cert.get("issuer", []):
                for key, val in rd:
                    issuer[key] = val
                    
            subject = {}
            for rd in cert.get("subject", []):
                for key, val in rd:
                    subject[key] = val

            sslsock.close()
            return {
                "issuer": issuer.get("commonName", issuer.get("organizationName")),
                "subject": subject.get("commonName"),
                "valid_from": cert.get("notBefore", ""),
                "valid_to": cert.get("notAfter", ""),
                "serial_number": cert.get("serialNumber", ""),
                "version": cert.get("version"),
                "status": "success"
            }
        except Exception as e:
            logger.warning(f"SSL handshake failed for {host}:{port}: {e}")
            return {"issuer": None, "subject": None, "valid_from": None,
                    "valid_to": None, "serial_number": None, "version": None,
                    "status": "unavailable", "message": str(e)}

osint_service = OSINTService()
