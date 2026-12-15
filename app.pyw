import subprocess
import tkinter as tk
from tkinter import messagebox, ttk

from tunnel import Settings, Tunnel


BACKGROUND = "#111922"
PANEL = "#1b2632"
FIELD = "#111a23"
TEXT = "#eef3f7"
MUTED = "#a6b7c9"
ACCENT = "#a3e8cf"


class App:
    def __init__(self, root):
        self.root = root
        self.tunnel = None
        self.ready = False
        self.last_log = ""
        self.copy_after = None
        try:
            self.settings = Settings.load()
        except (OSError, ValueError) as exc:
            self.settings = Settings()
            self.last_log = str(exc)

        root.title("Обратный прокси")
        root.geometry("620x468")
        root.minsize(560, 440)
        root.configure(background=BACKGROUND)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.style()

        content = ttk.Frame(root, padding=(26, 20))
        content.pack(fill="both", expand=True)
        ttk.Label(content, text="Обратный прокси", style="Title.TLabel").pack(anchor="w")
        ttk.Label(content, text="Офисный Linux → SSH → интернет с этого Windows-компьютера",
                  style="Muted.TLabel").pack(anchor="w", pady=(4, 16))

        connection = ttk.Frame(content, padding=(16, 13), style="Panel.TFrame")
        connection.pack(fill="x")
        connection.columnconfigure(0, weight=1)
        ttk.Label(connection, text="SSH-профиль или user@host", style="Panel.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(connection, text="Порт на Linux", style="Panel.TLabel").grid(row=0, column=1, sticky="w")
        self.target = tk.StringVar(value=self.settings.target)
        self.port = tk.StringVar(value=self.settings.port)
        self.target_input = ttk.Entry(connection, textvariable=self.target)
        self.target_input.grid(row=1, column=0, sticky="ew", padx=(0, 12), pady=(5, 9), ipady=4)
        self.target_input.focus_set()
        self.port_input = ttk.Entry(connection, textvariable=self.port, width=13)
        self.port_input.grid(row=1, column=1, sticky="ew", pady=(5, 9), ipady=4)
        self.connect_button = ttk.Button(connection, text="Подключить", style="Primary.TButton", command=self.toggle)
        self.connect_button.grid(row=2, column=0, sticky="w")
        ttk.Button(connection, text="Журнал SSH", command=self.show_log).grid(row=2, column=1, sticky="e")

        self.status = tk.StringVar(value="○  Отключено")
        self.detail = tk.StringVar(value="Сначала подключитесь к рабочему VPN.")
        ttk.Label(content, textvariable=self.status, style="Status.TLabel").pack(anchor="w", pady=(14, 3))
        ttk.Label(content, textvariable=self.detail, style="Muted.TLabel", wraplength=500).pack(anchor="w")

        instructions = ttk.Frame(content, padding=(16, 12), style="Panel.TFrame")
        instructions.pack(fill="x", pady=(15, 0))
        ttk.Label(instructions, text="Настройка на офисном Linux", style="Section.TLabel").pack(anchor="w")
        buttons = ttk.Frame(instructions, style="Panel.TFrame")
        buttons.pack(fill="x", pady=(7, 0))
        self.copy_buttons = []
        for title, getter in (
            ("Команды Linux", lambda: self.settings.linux_shell()),
            ("Настройки VS Code", lambda: self.settings.vscode()),
            ("Проверка IP", self.ip_command),
        ):
            button = ttk.Button(buttons, text=title, command=lambda get=getter: self.copy(get()))
            button.pack(side="left", padx=(0, 7))
            button.state(["disabled"])
            self.copy_buttons.append(button)
        self.hint = tk.StringVar(value="Вставьте команды в Linux или объедините JSON с настройками Remote.")
        ttk.Label(instructions, textvariable=self.hint, style="Hint.TLabel", wraplength=470).pack(anchor="w", pady=(6, 0))
        root.bind("<Return>", lambda _: self.connect() if self.tunnel is None else None)
        root.after(300, self.poll)

    def style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("TFrame", background=BACKGROUND)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("TLabel", background=BACKGROUND, foreground=TEXT, font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI Semibold", 23))
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Panel.TLabel", background=PANEL)
        style.configure("Section.TLabel", background=PANEL, font=("Segoe UI Semibold", 11))
        style.configure("Hint.TLabel", background=PANEL, foreground=MUTED, font=("Segoe UI", 9))
        style.configure("Status.TLabel", foreground=ACCENT, font=("Segoe UI Semibold", 12))
        style.configure("TEntry", foreground=TEXT, fieldbackground=FIELD, insertcolor=TEXT, bordercolor="#425366")
        style.map("TEntry", bordercolor=[("focus", ACCENT)], fieldbackground=[("disabled", PANEL)])
        style.configure("TButton", background="#2c3c4e", foreground=TEXT, bordercolor="#425366", padding=(10, 6))
        style.map("TButton", background=[("active", "#3d5066")], foreground=[("disabled", "#9ba8b6")])
        style.configure("Primary.TButton", background=ACCENT, foreground=BACKGROUND, bordercolor=ACCENT)
        style.map("Primary.TButton", background=[("active", "#bef5e0")])

    def toggle(self):
        if self.tunnel is None:
            self.connect()
        else:
            self.disconnect("Отключено", "SSH-туннель остановлен.")

    def connect(self):
        try:
            port = int(self.port.get())
        except ValueError:
            self.status.set("○  Ошибка")
            self.detail.set("Порт Linux должен быть числом от 1024 до 65535.")
            return
        settings = Settings(self.target.get().strip(), port, self.settings.password)
        try:
            settings.validate()
            settings.save()
            self.last_log = ""
            self.tunnel = Tunnel(settings)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            self.status.set("○  Ошибка")
            self.detail.set(str(exc))
            return
        self.settings = settings
        self.status.set("◌  Подключение")
        self.detail.set("Если SSH запросит пароль, код или подтверждение ключа, используйте его окно.")
        self.target_input.state(["disabled"])
        self.port_input.state(["disabled"])
        self.connect_button.configure(text="Отключить")

    def poll(self):
        if self.tunnel:
            exit_code = self.tunnel.process.poll()
            if exit_code is not None:
                self.disconnect("Соединение закрыто", f"SSH завершился с кодом {exit_code}. Подробности в журнале SSH.")
            elif not self.ready and self.tunnel.ready(self.tunnel.log_tail()):
                self.ready = True
                self.status.set("●  Подключено")
                self.detail.set(f"Прокси доступен на офисном Linux по адресу 127.0.0.1:{self.settings.port}.")
                for button in self.copy_buttons:
                    button.state(["!disabled"])
        self.root.after(300, self.poll)

    def disconnect(self, status, detail):
        if self.tunnel:
            self.last_log = self.tunnel.log_tail()
            try:
                self.tunnel.stop()
            except (OSError, subprocess.SubprocessError) as exc:
                self.last_log += f"\n{exc}"
                detail += " Проверьте журнал SSH."
            self.tunnel = None
        self.ready = False
        self.status.set(f"○  {status}")
        self.detail.set(detail)
        self.target_input.state(["!disabled"])
        self.port_input.state(["!disabled"])
        self.connect_button.configure(text="Подключить")
        for button in self.copy_buttons:
            button.state(["disabled"])

    def ip_command(self):
        return f"https_proxy='{self.settings.url}' curl -fsS --max-time 20 --noproxy '' https://api.ipify.org && printf '\\n'"

    def copy(self, value):
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.hint.set("Скопировано. В буфере обмена находится пароль прокси.")
        if self.copy_after:
            self.root.after_cancel(self.copy_after)
        self.copy_after = self.root.after(4500, self.reset_hint)

    def reset_hint(self):
        self.copy_after = None
        self.hint.set("Вставьте команды в Linux или объедините JSON с настройками Remote.")

    def show_log(self):
        output = self.tunnel.log_tail() if self.tunnel else self.last_log
        if not output:
            messagebox.showinfo("Журнал SSH", "Записей пока нет.", parent=self.root)
            return
        window = tk.Toplevel(self.root)
        window.title("Журнал SSH")
        window.geometry("740x400")
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        scroll = ttk.Scrollbar(frame)
        scroll.pack(side="right", fill="y")
        log = tk.Text(frame, background=FIELD, foreground=TEXT, font=("Consolas", 10),
                      yscrollcommand=scroll.set, wrap="word", padx=8, pady=8)
        log.pack(fill="both", expand=True)
        scroll.configure(command=log.yview)
        log.insert("1.0", output)
        log.see("end")
        log.configure(state="disabled")

    def close(self):
        if self.tunnel:
            self.disconnect("Отключено", "")
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
