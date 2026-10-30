-- Create the database for the login
CREATE DATABASE IF NOT EXISTS login_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'ids_id'@'localhost' IDENTIFIED BY 'ids_admin_id';
GRANT ALL PRIVILEGES ON login_db.* TO 'ids_id'@'localhost';
FLUSH PRIVILEGES;