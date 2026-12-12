from flask import request

def load_user(cursor):
    cursor.execute(f"SELECT * FROM users WHERE id = {request.args.get('id')}")
