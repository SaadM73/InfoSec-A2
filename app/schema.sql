-- SecureChat Database Schema
-- Only stores user credentials (NOT chat messages or transcripts)

CREATE DATABASE IF NOT EXISTS securechat;
USE securechat;

-- Users table with salted password hashing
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Display table structure
DESCRIBE users;

-- Show that table is empty initially
SELECT COUNT(*) as total_users FROM users;