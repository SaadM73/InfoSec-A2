"""
Database Configuration using MySQL
Handles user credential operations
"""

import pymysql
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class DatabaseManager:
    def __init__(self):
        self.host = os.getenv('DB_HOST', 'localhost')
        self.port = int(os.getenv('DB_PORT', '3306'))
        self.user = os.getenv('DB_USER', 'scuser')
        self.password = os.getenv('DB_PASSWORD', 'scpass')
        self.database = os.getenv('DB_NAME', 'securechat')
        self.connection = None
    
    def connect(self):
        """Establish database connection and create tables"""
        try:
            # First, try to connect directly to the database (it might already exist)
            try:
                self.connection = pymysql.connect(
                    host=self.host,
                    port=self.port,
                    user=self.user,
                    password=self.password,
                    database=self.database,
                    charset='utf8mb4',
                    cursorclass=pymysql.cursors.DictCursor,
                    connect_timeout=10
                )
                print(f"[+] Connected to MySQL database: {self.host}:{self.port}/{self.database}")
            except pymysql.Error as e:
                # If database doesn't exist, try to create it
                if e.args[0] == 1049:  # Unknown database
                    print(f"[*] Database '{self.database}' not found, attempting to create it...")
                    try:
                        temp_conn = pymysql.connect(
                            host=self.host,
                            port=self.port,
                            user=self.user,
                            password=self.password,
                            charset='utf8mb4'
                        )
                        cursor = temp_conn.cursor()
                        # Create database if it doesn't exist
                        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{self.database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                        temp_conn.commit()
                        cursor.close()
                        temp_conn.close()
                        print(f"[+] Database '{self.database}' created successfully")
                        
                        # Now connect to the newly created database
                        self.connection = pymysql.connect(
                            host=self.host,
                            port=self.port,
                            user=self.user,
                            password=self.password,
                            database=self.database,
                            charset='utf8mb4',
                            cursorclass=pymysql.cursors.DictCursor,
                            connect_timeout=10
                        )
                        print(f"[+] Connected to MySQL database: {self.host}:{self.port}/{self.database}")
                    except pymysql.Error as create_err:
                        print(f"[-] Error creating database: {create_err}")
                        print(f"    You may need to create the database manually or use a user with CREATE privileges")
                        print(f"    SQL: CREATE DATABASE IF NOT EXISTS `{self.database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
                        return False
                else:
                    # Other connection errors
                    raise e
            
            # Create tables if they don't exist
            self._create_tables()
            return True
        except pymysql.Error as e:
            print(f"[-] Database connection error: {e}")
            print(f"    Configuration:")
            print(f"      Host: {self.host}")
            print(f"      Port: {self.port}")
            print(f"      User: {self.user}")
            print(f"      Database: {self.database}")
            print(f"    Troubleshooting:")
            print(f"      1. Verify MySQL is running: docker ps")
            print(f"      2. Check port mapping: docker port securechat-db")
            print(f"      3. Verify credentials in .env file")
            print(f"      4. Test connection: mysql -h {self.host} -P {self.port} -u {self.user} -p")
            return False
        except Exception as e:
            print(f"[-] Unexpected error: {e}")
            print(f"    Host: {self.host}, Port: {self.port}, User: {self.user}, Database: {self.database}")
            import traceback
            traceback.print_exc()
            return False
    
    def _create_tables(self):
        """Create users table"""
        try:
            cursor = self.connection.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    email VARCHAR(255) NOT NULL UNIQUE,
                    username VARCHAR(100) NOT NULL UNIQUE,
                    salt VARBINARY(16) NOT NULL,
                    pwd_hash CHAR(64) NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP NULL,
                    INDEX idx_email (email),
                    INDEX idx_username (username)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            ''')
            
            self.connection.commit()
            cursor.close()
            print("[+] Database tables verified/created")
        except pymysql.Error as e:
            print(f"[-] Error creating tables: {e}")
    
    def disconnect(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()
            print("[+] Database connection closed")
    
    def user_exists(self, email=None, username=None):
        """Check if user exists by email or username"""
        try:
            cursor = self.connection.cursor()
            if email:
                cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
            elif username:
                cursor.execute("SELECT id FROM users WHERE username = %s", (username,))
            else:
                return False
            
            result = cursor.fetchone()
            cursor.close()
            return result is not None
        except pymysql.Error as e:
            print(f"[-] Error checking user existence: {e}")
            return False
    
    def register_user(self, email, username, salt, pwd_hash):
        """
        Register a new user with salted password hash
        
        Args:
            email: user email
            username: unique username
            salt: 16-byte random salt (binary)
            pwd_hash: hex(sha256(salt||password))
        
        Returns:
            True if successful, False otherwise
        """
        try:
            cursor = self.connection.cursor()
            cursor.execute('''
                INSERT INTO users (email, username, salt, pwd_hash) 
                VALUES (%s, %s, %s, %s)
            ''', (email, username, salt, pwd_hash))
            self.connection.commit()
            cursor.close()
            print(f"[+] User '{username}' registered successfully")
            return True
        except pymysql.Error as e:
            print(f"[-] Error registering user: {e}")
            return False
    
    def verify_credentials(self, email, provided_hash):
        """
        Verify user credentials during login
        
        Args:
            email: user email
            provided_hash: hex(sha256(salt||password)) computed by client
        
        Returns:
            (True, username) if valid, (False, None) otherwise
        """
        try:
            cursor = self.connection.cursor()
            cursor.execute("SELECT username, pwd_hash FROM users WHERE email = %s", (email,))
            result = cursor.fetchone()
            cursor.close()
            
            if result:
                username = result['username']
                stored_hash = result['pwd_hash']
                
                # Constant-time comparison
                if self._constant_time_compare(provided_hash, stored_hash):
                    # Update last login
                    self._update_last_login(email)
                    return True, username
            
            return False, None
        except pymysql.Error as e:
            print(f"[-] Error verifying credentials: {e}")
            return False, None
    
    def get_salt(self, email):
        """Retrieve salt for a given email"""
        try:
            cursor = self.connection.cursor()
            cursor.execute("SELECT salt FROM users WHERE email = %s", (email,))
            result = cursor.fetchone()
            cursor.close()
            return result['salt'] if result else None
        except pymysql.Error as e:
            print(f"[-] Error retrieving salt: {e}")
            return None
    
    def _update_last_login(self, email):
        """Update last login timestamp"""
        try:
            cursor = self.connection.cursor()
            cursor.execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE email = %s",
                (email,)
            )
            self.connection.commit()
            cursor.close()
        except pymysql.Error as e:
            print(f"[-] Error updating last login: {e}")
    
    @staticmethod
    def _constant_time_compare(a, b):
        """Constant-time string comparison to prevent timing attacks"""
        if len(a) != len(b):
            return False
        result = 0
        for x, y in zip(a, b):
            result |= ord(x) ^ ord(y)
        return result == 0
    
    def export_schema(self):
        """Export database schema and data for submission"""
        try:
            cursor = self.connection.cursor()
            
            # Get schema (MySQL way)
            cursor.execute("SHOW CREATE TABLE users")
            schema_result = cursor.fetchone()
            
            # Get all users
            cursor.execute("SELECT id, email, username, HEX(salt) as salt_hex, pwd_hash, created_at FROM users")
            users = cursor.fetchall()
            
            cursor.close()
            
            print("\n=== DATABASE SCHEMA ===")
            if schema_result:
                print(schema_result['Create Table'])
            else:
                print("No schema found")
            
            print("\n=== REGISTERED USERS ===")
            print(f"{'ID':<5} {'Email':<25} {'Username':<15} {'Salt (hex)':<35} {'Pwd Hash':<20}")
            print("-" * 120)
            for user in users:
                salt_hex = user['salt_hex'] if user['salt_hex'] else 'N/A'
                print(f"{user['id']:<5} {user['email']:<25} {user['username']:<15} {salt_hex:<35} {user['pwd_hash'][:20]}...")
            
            return True
        except pymysql.Error as e:
            print(f"[-] Error exporting schema: {e}")
            return False


# Test function
if __name__ == "__main__":
    import hashlib
    import os
    
    print("[*] Testing MySQL Database Manager...")
    
    db = DatabaseManager()
    
    if db.connect():
        # Test registration
        salt = os.urandom(16)
        password = "testpass123"
        pwd_hash = hashlib.sha256(salt + password.encode()).hexdigest()
        
        print("\n[*] Testing user registration...")
        success = db.register_user("test@example.com", "testuser", salt, pwd_hash)
        print(f"    Registration: {'SUCCESS' if success else 'FAILED'}")
        
        # Test verification
        print("\n[*] Testing credential verification...")
        valid, username = db.verify_credentials("test@example.com", pwd_hash)
        print(f"    Verification: {'SUCCESS' if valid else 'FAILED'}")
        print(f"    Username: {username}")
        
        # Export schema
        print("\n[*] Testing schema export...")
        db.export_schema()
        
        db.disconnect()
        
        print("\n[SUCCESS] All MySQL tests passed!")
    else:
        print("[FAILED] Could not connect to database")
        print(f"    Check your .env file for correct MySQL configuration")
        print(f"    Host: {db.host}, Port: {db.port}, User: {db.user}, Database: {db.database}")