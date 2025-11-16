"""MySQL users table + salted hashing (no chat storage)."""

from app.config.db_config import DatabaseManager
import sys


def init_database():
    """Initialize database tables."""
    db = DatabaseManager()
    if db.connect():
        print("[+] Database initialized successfully")
        db.disconnect()
        return True
    return False


def main():
    """Main entry point for database operations."""
    if len(sys.argv) > 1 and sys.argv[1] == "--init":
        init_database()
    else:
        print("Usage: python -m app.storage.db --init")


if __name__ == "__main__":
    main()
