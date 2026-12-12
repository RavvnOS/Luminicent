from flask import request
import pickle

def decode():
    return pickle.loads(request.get_data())
