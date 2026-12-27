import os

from alembic import context
from sqlalchemy import create_engine, pool, text
from vpp_common.models import Base

target_metadata = Base.metadata


def run() -> None:
    engine = create_engine(os.environ["DATABASE_URL"], poolclass=pool.NullPool)
    with engine.connect() as connection:
        # Un seul processus migre à la fois
        connection.execute(text("SELECT pg_advisory_lock(727274)"))
        connection.commit()
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


run()
