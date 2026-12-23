from flask import request
import os

def ping():
    os.system("ping " + request.args.get("host"))
