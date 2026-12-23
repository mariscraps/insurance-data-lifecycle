"""Start the local MongoDB and Flask application for VS Code terminal use."""

import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path


ROOT = Path(__file__).resolve().parent
URL = "http://127.0.0.1:5000/login"
VENV_PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"
LOG_DIR = ROOT / "data" / "logs"
MONGO_STARTED = False
APP_PROCESS = None


def run(command, **kwargs):
    return subprocess.run(command, cwd=ROOT, check=True, **kwargs)


def docker_engine_ready(docker):
    try:
        result = subprocess.run(
            [docker, "info"],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def start_docker_desktop(docker):
    if docker_engine_ready(docker):
        return

    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    desktop = Path(program_files) / "Docker" / "Docker" / "Docker Desktop.exe"
    if not desktop.exists():
        raise RuntimeError(
            "Docker Engine is unavailable and Docker Desktop was not found. "
            "Install Docker Desktop, then retry."
        )

    print("Starting Docker Desktop...")
    subprocess.Popen([str(desktop)], cwd=ROOT)
    for _ in range(60):
        time.sleep(2)
        if docker_engine_ready(docker):
            return
    raise RuntimeError(
        "Docker Engine did not become ready within 120 seconds. "
        "Check Docker Desktop and retry."
    )


def start_mongodb(docker):
    global MONGO_STARTED

    print("Starting MongoDB...")
    run([docker, "compose", "up", "-d", "mongodb"])
    MONGO_STARTED = True

    for _ in range(45):
        result = subprocess.run(
            [
                docker,
                "compose",
                "exec",
                "-T",
                "mongodb",
                "mongosh",
                "--quiet",
                "--eval",
                "db.adminCommand('ping').ok",
            ],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if result.returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError(
        "MongoDB did not respond within 90 seconds. "
        "Check its logs with: docker compose logs mongodb"
    )


def prepare_python():
    if not VENV_PYTHON.exists():
        print("Creating the Python virtual environment...")
        run([sys.executable, "-m", "venv", str(ROOT / ".venv")])

    print("Checking and installing Python dependencies...")
    run([str(VENV_PYTHON), "-m", "pip", "install", "-r", "requirements.txt"])


def wait_for_web_server(process):
    for _ in range(45):
        if process.poll() is not None:
            raise RuntimeError(
                "Flask exited during startup. Check data/logs/web.stderr.log."
            )
        try:
            with urllib.request.urlopen(URL, timeout=2) as response:
                if response.status == 200:
                    return
                time.sleep(1)
        except (OSError, urllib.error.URLError):
            time.sleep(1)
    raise RuntimeError(
        "The web application did not respond. Check data/logs/web.stderr.log."
    )


def stop_services(docker):
    global APP_PROCESS

    if APP_PROCESS is not None and APP_PROCESS.poll() is None:
        APP_PROCESS.terminate()
        try:
            APP_PROCESS.wait(timeout=10)
        except subprocess.TimeoutExpired:
            APP_PROCESS.kill()
            APP_PROCESS.wait()

    if MONGO_STARTED:
        print("Stopping MongoDB (its data volume is preserved)...")
        result = subprocess.run(
            [docker, "compose", "stop", "mongodb"],
            cwd=ROOT,
            check=False,
        )
        if result.returncode != 0:
            print("Warning: MongoDB could not be stopped automatically.")


def main():
    global APP_PROCESS

    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError(
            "Docker was not found. Install Docker Desktop and make sure docker is in PATH."
        )

    start_docker_desktop(docker)
    try:
        start_mongodb(docker)
        prepare_python()

        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with (LOG_DIR / "web.stdout.log").open("wb") as stdout_log:
            with (LOG_DIR / "web.stderr.log").open("wb") as stderr_log:
                APP_PROCESS = subprocess.Popen(
                    [
                        str(VENV_PYTHON),
                        "-m",
                        "flask",
                        "--app",
                        "app",
                        "run",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        "5000",
                    ],
                    cwd=ROOT,
                    stdout=stdout_log,
                    stderr=stderr_log,
                )
                wait_for_web_server(APP_PROCESS)
                print(f"Application is ready: {URL}")
                print("Press Ctrl+C in this VS Code terminal to stop Flask and MongoDB.")
                webbrowser.open(URL)

                while APP_PROCESS.poll() is None:
                    time.sleep(1)
                if APP_PROCESS.returncode != 0:
                    raise RuntimeError(
                        f"Flask exited with code {APP_PROCESS.returncode}. "
                        "Check data/logs/web.stderr.log."
                    )
    finally:
        stop_services(docker)


if __name__ == "__main__":
    exit_code = 0
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopping the application...")
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Startup failed: {error}", file=sys.stderr)
        exit_code = 1
    sys.exit(exit_code)
