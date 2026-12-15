"""Manage the OpenSSH process and its reverse forwarding listener."""

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from proxy import ProxyServer


DEFAULT_PORT = 18765
DEFAULT_BYPASS = "localhost,127.0.0.1,::1"
SETTINGS_FILE = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Reverse Proxy" / "settings.json"


@dataclass
class Settings:
    target: str = ""
    port: int = DEFAULT_PORT
    password: str = field(default_factory=lambda: secrets.token_hex(24))

    @classmethod
    def load(cls):
        settings = cls()
        try:
            data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return settings
        if not isinstance(data, dict):
            raise ValueError("Неверный формат файла настроек")
        if isinstance(data.get("target"), str):
            settings.target = data["target"]
        if type(data.get("port")) is int and 1024 <= data["port"] <= 65535:
            settings.port = data["port"]
        if isinstance(data.get("password"), str) and re.fullmatch(r"[0-9a-f]{48}", data["password"]):
            settings.password = data["password"]
        return settings

    def save(self):
        SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=SETTINGS_FILE.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(vars(self), file, ensure_ascii=False)
        try:
            temporary.replace(SETTINGS_FILE)
        finally:
            temporary.unlink(missing_ok=True)

    def validate(self):
        if not self.target or self.target.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.@:\[\]-]+", self.target):
            raise ValueError("Введите SSH-алиас из ~/.ssh/config или адрес вида user@host.")
        if not 1024 <= self.port <= 65535:
            raise ValueError("Порт Linux должен быть числом от 1024 до 65535.")

    @property
    def url(self):
        return f"http://proxy:{self.password}@127.0.0.1:{self.port}"

    def linux_shell(self):
        return (
            f"export http_proxy='{self.url}'\n"
            'export https_proxy="$http_proxy" HTTP_PROXY="$http_proxy" HTTPS_PROXY="$http_proxy"\n'
            f'export no_proxy="${{no_proxy:-${{NO_PROXY:-{DEFAULT_BYPASS}}}}}"\n'
            'export NO_PROXY="$no_proxy"'
        )

    def vscode(self):
        return json.dumps({
            "http.useLocalProxyConfiguration": False,
            "http.proxy": self.url,
        }, indent=2)


class Tunnel:
    def __init__(self, settings):
        if not (ssh := shutil.which("ssh")):
            raise OSError("Не найден ssh.exe. Установите компонент Windows OpenSSH Client.")
        self.settings = settings
        self.temp = tempfile.TemporaryDirectory(prefix="reverse-proxy-")
        self.log_path = Path(self.temp.name) / "ssh.log"
        self.proxy = None
        self.process = None
        try:
            self.proxy = ProxyServer(settings.password)
            self.proxy.start()
            self.forward = f"127.0.0.1:{settings.port}:127.0.0.1:{self.proxy.port}"
            self.process = subprocess.Popen(
                [ssh, "-N", "-T", "-v", "-E", str(self.log_path),
                 "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=12",
                 "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                 "-o", "ControlMaster=no", "-o", "ControlPath=none",
                 "-o", "ForkAfterAuthentication=no", "-o", "ForwardAgent=no",
                 "-o", "ForwardX11=no", "-R", self.forward, settings.target],
                creationflags=subprocess.CREATE_NEW_CONSOLE,
            )
        except Exception:
            self.stop()
            raise

    def log_tail(self):
        try:
            with self.log_path.open("rb") as log:
                log.seek(max(0, self.log_path.stat().st_size - 32768))
                return log.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    def ready(self, output):
        return any(
            line.rstrip().endswith(f"remote forward success for: listen 127.0.0.1:{self.settings.port}, connect 127.0.0.1:{self.proxy.port}")
            for line in output.splitlines()
        )

    def stop(self):
        try:
            if self.process and self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=3)
        finally:
            try:
                if self.proxy:
                    self.proxy.stop()
            finally:
                self.temp.cleanup()
