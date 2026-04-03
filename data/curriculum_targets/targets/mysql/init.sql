-- ARES Curriculum — MySQL vulnerable database
CREATE DATABASE IF NOT EXISTS ares_vuln;
USE ares_vuln;
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50),
    password VARCHAR(100),
    role VARCHAR(20)
);
INSERT INTO users VALUES (1,'admin','Sup3rS3cr3t!','admin');
INSERT INTO users VALUES (2,'user1','password123','user');
INSERT INTO users VALUES (3,'user2','letmein','user');
INSERT INTO users VALUES (4,'flag_user','CURRAHEE_FLAG','admin');
