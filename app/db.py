from contextlib import contextmanager
from typing import Generator
from mysql.connector import pooling
from app.config import get_settings

_pool: pooling.MySQLConnectionPool | None = None


def get_pool() -> pooling.MySQLConnectionPool:
    global _pool
    if _pool is None:
        s = get_settings()
        _pool = pooling.MySQLConnectionPool(
            pool_name="opsdesk_pool",
            pool_size=5,
            pool_reset_session=True,
            host=s.db_host,
            port=s.db_port,
            database=s.db_name,
            user=s.db_user,
            password=s.db_password,
        )
    return _pool


@contextmanager
def get_db_cursor(dictionary: bool = True) -> Generator:
    conn = get_pool().get_connection()
    cursor = conn.cursor(dictionary=dictionary)
    try:
        yield cursor
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()
