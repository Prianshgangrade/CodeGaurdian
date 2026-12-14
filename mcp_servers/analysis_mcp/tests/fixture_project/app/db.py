import os
import sqlite3


def find_user(conn, name):
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE name = '%s'" % name
    cur.execute(query)
    return cur.fetchall()


def open_db(path):
    return sqlite3.connect(path)
