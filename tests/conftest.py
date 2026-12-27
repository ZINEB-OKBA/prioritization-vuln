import os

# Valeurs factices : les tests unitaires n'ouvrent aucune connexion
os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://test:test@localhost:1/test")
os.environ.setdefault("JWT_SECRET", "secret-de-test-uniquement-0123456789abcdef")
