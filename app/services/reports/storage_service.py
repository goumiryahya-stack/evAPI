"""
services/storage_service.py
───────────────────────────
Service de gestion de stockage de fichiers (I/O) hautement sécurisé.

Conception de sécurité :
  1. Root Directory Isolation : Tous les fichiers sont dans un sous-dossier `storage/` 
     en dehors du code source (`app/`).
  2. BOLA Prevention (User Isolation) : Chaque utilisateur a son propre sous-dossier `users/{user_id}`.
  3. Path Traversal Prevention : L'utilisation de `pathlib.Path.resolve()` garantit 
     que le chemin final ne s'échappe jamais du dossier de l'utilisateur (ex: via des `../..`).
  4. Sécurisation des noms de fichiers : Utilisation d'UUIDs pour le stockage physique 
     au lieu du nom de fichier original fourni par l'utilisateur (anti-RCE et contournement WAF).
"""

import os
import shutil
import uuid
from pathlib import Path
from fastapi import UploadFile, HTTPException, status

# Le dossier racine de stockage physique se trouve à la racine du backend (hors de 'app/')
BASE_STORAGE_PATH = Path(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "storage")))

class StorageService:
    def __init__(self):
        # S'assurer que le dossier racine existe
        BASE_STORAGE_PATH.mkdir(parents=True, exist_ok=True)

    def _get_user_directory(self, user_id: str, subfolder: str = "uploads") -> Path:
        """
        Renvoie et crée (si nécessaire) le dossier sécurisé de l'utilisateur.
        Ex: storage/users/1234-abcd/uploads/
        """
        user_dir = BASE_STORAGE_PATH / "users" / str(user_id) / subfolder
        # Résolution absolue pour éliminer tout '..' ou '.'
        resolved_dir = user_dir.resolve()

        # [SÉCURITÉ] Path Traversal Check
        # On vérifie formellement que le dossier résolu commence bien par notre base
        if not str(resolved_dir).startswith(str(BASE_STORAGE_PATH)):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, 
                detail="Tentative de manipulation de chemin (Path Traversal) détectée."
            )
        
        resolved_dir.mkdir(parents=True, exist_ok=True)
        return resolved_dir

    async def save_upload_file(self, upload_file: UploadFile, user_id: str) -> str:
        """
        Enregistre un fichier uploadé (ex: Swagger/OpenAPI) de manière sécurisée.
        Renvoie le chemin absolu — revalidé par get_file_path() avant usage.
        """
        user_dir = self._get_user_directory(user_id, subfolder="uploads")
        
        # [SÉCURITÉ] Renommage systématique avec un UUID pour détruire toute charge malveillante dans le nom
        # On conserve uniquement l'extension si elle est sûre.
        extension = ""
        if upload_file.filename and "." in upload_file.filename:
            ext = upload_file.filename.split(".")[-1].lower()
            # Autoriser uniquement json ou yaml
            if ext in ["json", "yaml", "yml"]:
                extension = f".{ext}"

        safe_filename = f"{uuid.uuid4()}{extension}"
        file_path = user_dir / safe_filename

        try:
            with file_path.open("wb") as buffer:
                # Streaming asynchrone pour éviter de saturer la RAM (DoS Prevention)
                shutil.copyfileobj(upload_file.file, buffer)
        finally:
            upload_file.file.close()

        # Retourner le chemin absolu sous forme de string pour stockage DB
        return str(file_path)

    def save_generated_pdf(self, pdf_content: bytes, user_id: str) -> str:
        """
        Enregistre un PDF généré en interne par l'application.
        """
        user_dir = self._get_user_directory(user_id, subfolder="reports")
        safe_filename = f"report_{uuid.uuid4()}.pdf"
        file_path = user_dir / safe_filename
        
        with file_path.open("wb") as f:
            f.write(pdf_content)
            
        return str(file_path)

    def get_file_path(self, relative_or_absolute_path: str, user_id: str) -> Path:
        """
        Valide qu'un chemin de fichier demandé appartient bien à l'utilisateur.
        [SÉCURITÉ] Prévient l'accès aux fichiers des autres clients (BOLA).
        """
        requested_path = Path(relative_or_absolute_path).resolve()
        user_base_dir = (BASE_STORAGE_PATH / "users" / str(user_id)).resolve()

        if not str(requested_path).startswith(str(user_base_dir)):
             raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, 
                detail="Accès non autorisé à ce fichier (BOLA Detection)."
            )
        
        if not requested_path.exists() or not requested_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, 
                detail="Fichier introuvable."
            )

        return requested_path

    def delete_file(self, file_path_str: str, user_id: str) -> bool:
        """
        Supprime physiquement un fichier après avoir validé l'appartenance.
        Ne lève pas d'erreur si le fichier n'existe pas déjà (idempotence).
        """
        if not file_path_str:
            return False

        try:
            # get_file_path gère déjà la validation de sécurité
            file_path = self.get_file_path(file_path_str, user_id)
            file_path.unlink()
            return True
        except HTTPException:
            # Fichier introuvable ou BOLA
            return False
        except Exception as e:
            print(f"Erreur lors de la suppression du fichier {file_path_str}: {e}")
            return False

# Instance singleton
storage_service = StorageService()
