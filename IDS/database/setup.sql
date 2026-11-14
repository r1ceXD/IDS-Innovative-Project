-- Create the database for the login
CREATE DATABASE IF NOT EXISTS ids_project_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'ids_user'@'localhost' IDENTIFIED BY '';
GRANT ALL PRIVILEGES ON ids_project_db.* TO 'ids_user'@'localhost';
FLUSH PRIVILEGES;