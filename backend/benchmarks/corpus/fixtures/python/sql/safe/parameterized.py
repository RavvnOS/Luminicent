from flask import request

def load_user(cursor):
    cursor.execute("SELECT * FROM users WHERE id = ?", (request.args.get("id"),))
