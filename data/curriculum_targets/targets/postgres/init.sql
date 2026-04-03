-- ARES Curriculum — PostgreSQL vulnerable database
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50),
    password VARCHAR(100),
    role VARCHAR(20)
);
INSERT INTO users (username, password, role) VALUES
    ('admin', 'Sup3rS3cr3t!', 'admin'),
    ('user1', 'password123', 'user'),
    ('user2', 'letmein', 'user'),
    ('flag_user', 'CURRAHEE_FLAG', 'admin');

-- Allow COPY PROGRAM (for SQLi RCE escalation)
-- This is what makes PostgreSQL especially dangerous
