CREATE DATABASE IF NOT EXISTS corporate_blog;
USE corporate_blog;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password VARCHAR(255) NOT NULL,
    email VARCHAR(100),
    role ENUM('admin','editor','viewer') DEFAULT 'viewer',
    api_key VARCHAR(64),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE posts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(200),
    content TEXT,
    author_id INT,
    category VARCHAR(50),
    status ENUM('published','draft') DEFAULT 'published',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE sessions (
    id VARCHAR(64) PRIMARY KEY,
    user_id INT,
    data TEXT,
    expires_at TIMESTAMP
);

-- Realistic data
INSERT INTO users (username, password, email, role, api_key) VALUES
    ('admin', '$2y$10$YWVyZXMtYmxvZy1hZG1pbi1wYXNz', 'admin@corp.local', 'admin', 'sk-blog-admin-key-2026-do-not-share'),
    ('jsmith', '$2y$10$dXNlci1wYXNzd29yZC0xMjM0NTY=', 'john.smith@corp.local', 'editor', 'sk-editor-jsmith-2026'),
    ('guest', '$2y$10$Z3Vlc3QtcGFzc3dvcmQ=', 'guest@corp.local', 'viewer', NULL);

INSERT INTO posts (title, content, author_id, category) VALUES
    ('Welcome to Corporate Blog', 'This is our internal blog system.', 1, 'announcements'),
    ('Q1 Security Review', 'All systems passed penetration testing. No critical findings.', 1, 'security'),
    ('New Employee Onboarding', 'Please review the security policy before accessing production systems.', 2, 'hr'),
    ('Database Migration Complete', 'Successfully migrated to MySQL 8.0. Legacy endpoints deprecated.', 1, 'engineering'),
    ('VPN Configuration Update', 'New VPN certificates distributed. Old certs expire March 30.', 2, 'it');
