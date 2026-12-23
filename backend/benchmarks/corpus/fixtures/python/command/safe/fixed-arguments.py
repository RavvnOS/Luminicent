import subprocess

def status():
    subprocess.run(["git", "status"], check=True)
