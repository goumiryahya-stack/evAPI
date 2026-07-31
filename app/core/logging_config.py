"""
core/logging_config.py
────────────────────────
Logging JSON structuré pour tout le projet (racine du logger "evapi").

Chaque ligne de log est un objet JSON (1 log = 1 ligne), exploitable par un
outil de parsing (DataDog, Splunk, ELK...). Les logs qui ne fournissent pas
scan_id/action/duration_ms (la majorité des logs génériques hors scan)
sortent quand même en JSON valide — ces champs valent simplement `null`.
"""

import logging
import sys

from pythonjsonlogger import jsonlogger

# Les vrais noms d'attributs LogRecord sont asctime/name/levelname — pas
# timestamp/logger/level. On les renomme en sortie pour obtenir le schéma
# JSON demandé, sans quoi python-json-logger sort ces champs à `null`.
_LOG_FORMAT = "%(asctime)s %(name)s %(levelname)s %(message)s %(scan_id)s %(action)s %(duration_ms)s"
_RENAME_FIELDS = {"asctime": "timestamp", "name": "logger", "levelname": "level"}


def configure_json_logging(level: int = logging.INFO) -> None:
    """
    Configure le logger racine "evapi" (parent de evapi.scan_engine,
    evapi.zap_service, etc.) pour émettre du JSON structuré sur stdout.

    Idempotent : n'ajoute pas de handler en double si déjà appelé (utile en
    dev avec --reload, qui peut réexécuter le module de démarrage).
    """
    logger = logging.getLogger("evapi")
    logger.setLevel(level)

    if any(isinstance(h.formatter, jsonlogger.JsonFormatter) for h in logger.handlers):
        return

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(jsonlogger.JsonFormatter(_LOG_FORMAT, rename_fields=_RENAME_FIELDS))
    logger.addHandler(handler)
    logger.propagate = False
