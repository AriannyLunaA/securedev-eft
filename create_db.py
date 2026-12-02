import sqlite3
from werkzeug.security import generate_password_hash

conn = sqlite3.connect('example.db')
c = conn.cursor()

c.execute('DROP TABLE IF EXISTS comments')
c.execute('DROP TABLE IF EXISTS users')

c.execute('''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    )
''')

c.execute('''
    INSERT INTO users (username, password, role) VALUES
    ('admin', ?, 'admin'),
    ('user', ?, 'user')
''', (generate_password_hash('password'), generate_password_hash('password')))

c.execute('''
    CREATE TABLE comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        comment TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )
''')

conn.commit()
conn.close()

print("Base de datos segura inicializada con hashes con salt.")
