"""
services/ai_service.py
───────────────────────
Service IA — Intégration avec Ollama (LLM local).

Objectif : Envoyer les logs et vulnérabilités d'un scan à un modèle LLM local
(ex: llama3, mistral) pour générer des recommandations de remédiation
personnalisées et un résumé exécutif intelligible.

Statut : Architecture en place, stub prêt pour l'intégration.
Prérequis : Ollama installé et démarré (ollama serve).
"""

import httpx
import json
from app.core.config import settings


class OllamaService:
    """
    Client pour l'API Ollama locale.
    
    Usage :
        ai = OllamaService()
        recommendation = await ai.generate_recommendation(vuln_data)
    """

    def __init__(self):
        self.base_url = settings.OLLAMA_BASE_URL
        self.model = settings.OLLAMA_MODEL

    async def is_available(self) -> bool:
        """Vérifie qu'Ollama est démarré et accessible."""
        try:
            async with httpx.AsyncClient(timeout=3) as client:
                resp = await client.get(f"{self.base_url}/api/tags")
                return resp.status_code == 200
        except Exception:
            return False

    async def generate_recommendation(self, vulnerability: dict) -> str | None:
        """
        Génère une recommandation de remédiation pour une vulnérabilité.

        Prompt engineering : on structure le prompt pour que le modèle
        réponde en français, de manière concise et actionnable.

        Args:
            vulnerability : dict avec title, description, owasp_category, severity

        Returns:
            str : recommandation générée, ou None si Ollama est indisponible
        """
        prompt = f"""Tu es un expert en cybersécurité API (OWASP).
Analyse cette vulnérabilité et donne une recommandation de remédiation concrète en 3-5 phrases.

Vulnérabilité : {vulnerability.get('title')}
Catégorie OWASP : {vulnerability.get('owasp_category')}
Sévérité : {vulnerability.get('severity')}
Description : {vulnerability.get('description')}

Réponds uniquement avec la recommandation, sans introduction ni conclusion."""

        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.post(
                    f"{self.base_url}/api/generate",
                    json={
                        "model": self.model,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"temperature": 0.3, "num_predict": 200},
                    },
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return data.get("response", "").strip()
        except Exception:
            pass
        return None

    async def generate_executive_summary(self, scan_data: dict) -> str | None:
        """
        Génère un résumé exécutif du rapport de scan pour un public non-technique.

        Args:
            scan_data : dict avec url, score, findings (liste de vulnérabilités)
        """
        findings_summary = "\n".join([
            f"- [{v.get('severity')}] {v.get('title')} ({v.get('owasp_category')})"
            for v in scan_data.get("findings", [])
        ])

        prompt = f"""Tu es un expert en sécurité API. Rédige un résumé exécutif en français
pour un rapport de sécurité destiné à un responsable technique non-spécialiste.

API auditée : {scan_data.get('url')}
Score de sécurité : {scan_data.get('score')}/100
Vulnérabilités détectées :
{findings_summary if findings_summary else "Aucune vulnérabilité détectée."}

Résumé (5-7 phrases, ton professionnel, conseils prioritaires) :"""

        try:
            async with httpx.AsyncClient(timeout=45) as client:
                resp = await client.post(
                    f"{self.base_url}/api/generate",
                    json={
                        "model": self.model,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"temperature": 0.4, "num_predict": 350},
                    },
                )
                if resp.status_code == 200:
                    return resp.json().get("response", "").strip()
        except Exception:
            pass
        return None


# Instance singleton exportée
ollama_service = OllamaService()
