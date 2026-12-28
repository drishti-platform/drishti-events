#!/usr/bin/env python3
# Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE.
"""The operator command of Drishti Events (Python standard library only; Linux and Windows).

  python tools/drishti_events.py start         start the server in the background and wait until /health answers UP
  python tools/drishti_events.py stop          stop exactly the PID in <data>/drishti-events.pid
  python tools/drishti_events.py status        running or not, and /health
  python tools/drishti_events.py health        each component's health in words (needs DRISHTI_EVENTS_ADMIN_KEY)
  python tools/drishti_events.py rules-check   check the rules file without a server
  python tools/drishti_events.py config-doc    regenerate docs/CONFIGURATION.md from the server's settings classes

Locations come from two environment variables, never from the current folder:
  DRISHTI_EVENTS_HOME  the install folder: config/application.yaml, config/events-rules.yaml, and the jar (or a source checkout)
  DRISHTI_EVENTS_DATA  the one folder the server writes to (audit, logs, PID file, switches)
Ports: DRISHTI_EVENTS_PUBLIC_PORT (default 18500) and DRISHTI_EVENTS_ADMIN_PORT (default 18501), the same variables the server reads.
"""
import glob
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

VERSION = "0.1.0"


def fail(words):
    print(words, file=sys.stderr)
    sys.exit(1)


def env_path(name):
    value = os.environ.get(name, "")
    if not value or not os.path.isabs(value):
        fail(f"{name} must be set to an absolute path (now '{value}')")
    return value


def home():
    return env_path("DRISHTI_EVENTS_HOME")


def data():
    return env_path("DRISHTI_EVENTS_DATA")


def jar():
    h = home()
    for candidate in [os.path.join(h, f"drishti-events-{VERSION}.jar"),
                      os.path.join(h, "java", "events-server", "target", f"drishti-events-{VERSION}.jar")]:
        if os.path.isfile(candidate):
            return candidate
    found = sorted(glob.glob(os.path.join(h, "drishti-events-*.jar")))
    if found:
        return found[-1]
    fail(f"no drishti-events-{VERSION}.jar in {h} (build: cd java && ./mvnw clean verify)")


def java():
    jh = os.environ.get("JAVA_HOME")
    exe = "java.exe" if os.name == "nt" else "java"
    return os.path.join(jh, "bin", exe) if jh else exe


def public_port():
    return int(os.environ.get("DRISHTI_EVENTS_PUBLIC_PORT", "18500"))


def admin_port():
    return int(os.environ.get("DRISHTI_EVENTS_ADMIN_PORT", "18501"))


def pid_file():
    return os.path.join(data(), "drishti-events.pid")


def read_pid():
    try:
        with open(pid_file(), encoding="utf-8") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def alive(pid):
    if pid is None:
        return False
    if os.name == "nt":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def get(url, headers=None, timeout=3):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read().decode("utf-8")


def public_health():
    try:
        status, body = get(f"http://127.0.0.1:{public_port()}/health")
        return json.loads(body).get("status", "?")
    except urllib.error.HTTPError as e:
        return "DOWN" if e.code == 503 else f"HTTP {e.code}"
    except OSError:
        return "unreachable"


def start():
    if alive(read_pid()):
        fail(f"already running (PID {read_pid()})")
    config = os.path.join(home(), "config", "application.yaml")
    if not os.path.isfile(config):
        fail(f"no settings file at {config}")
    logs = os.path.join(data(), "logs")
    os.makedirs(logs, exist_ok=True)
    cmd = [java(), "-Xmx256m", "-XX:+UseCompactObjectHeaders", "-jar", jar(), f"--spring.config.additional-location=file:{config}"]
    out = open(os.path.join(logs, "console.log"), "ab")
    kwargs = {"stdout": out, "stderr": subprocess.STDOUT, "stdin": subprocess.DEVNULL, "cwd": data()}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | 0x00000008  # DETACHED_PROCESS
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)
    for _ in range(60):
        time.sleep(1)
        if proc.poll() is not None:
            fail(f"the server stopped at start (exit {proc.returncode}); see {os.path.join(logs, 'console.log')}")
        if public_health() == "UP":
            print(f"started: PID {proc.pid}, public port {public_port()}, admin http://127.0.0.1:{admin_port()}/admin/")
            return
    fail(f"no UP answer from /health within 60 s (PID {proc.pid}); see {os.path.join(logs, 'console.log')}")


def stop():
    pid = read_pid()
    if not alive(pid):
        print("not running")
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True)
    else:
        os.kill(pid, signal.SIGTERM)
    for _ in range(30):
        time.sleep(1)
        if not alive(pid):
            print(f"stopped PID {pid}")
            return
    fail(f"PID {pid} did not stop within 30 s; stop it by that PID")


def status():
    pid = read_pid()
    print(f"{'running' if alive(pid) else 'not running'}" + (f" (PID {pid})" if alive(pid) else "") + f"; /health: {public_health()}")


def health():
    key = os.environ.get("DRISHTI_EVENTS_ADMIN_KEY")
    if not key:
        print(f"/health: {public_health()} (set DRISHTI_EVENTS_ADMIN_KEY for each component in words)")
        return
    base = f"http://127.0.0.1:{admin_port()}/admin/api/v1"
    req = urllib.request.Request(base + "/session", data=json.dumps({"key": key}).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            cookie = r.headers.get("Set-Cookie", "").split(";")[0]
        _, body = get(base + "/health", {"Cookie": cookie})
    except (urllib.error.HTTPError, OSError) as e:
        fail(f"the admin port did not answer: {e}")
    h = json.loads(body)
    print(f"overall: {h['status']}")
    for c in h["components"]:
        print(f"  {c['component']:<13} {c['status']:<9} {c['words']}")


def run_main(main_class, *args):
    cmd = [java(), f"-Dloader.main={main_class}", "-cp", jar(), "org.springframework.boot.loader.launch.PropertiesLauncher", *args]
    return subprocess.run(cmd).returncode


def rules_check():
    path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(home(), "config", "events-rules.yaml")
    sys.exit(run_main("com.ash.drishtiplatform.events.rules.RulesCheck", os.path.abspath(path)))


def config_doc():
    sys.exit(run_main("com.ash.drishtiplatform.events.config.ConfigDoc", os.path.join(home(), "docs", "CONFIGURATION.md")))


COMMANDS = {"start": start, "stop": stop, "status": status, "health": health, "rules-check": rules_check, "config-doc": config_doc}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(__doc__)
        sys.exit(2)
    COMMANDS[sys.argv[1]]()
