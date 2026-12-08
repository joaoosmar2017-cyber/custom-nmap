import socket
import threading
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# Dicionário básico de portas comuns para identificação rápida
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 27017: "MongoDB"
}

class PyNmapGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("PyNmap - Scanner de Portas")
        self.root.geometry("780x580")
        self.root.minsize(680, 500)
        
        self.is_scanning = False
        self.stop_event = threading.Event()
        
        self._setup_styles()
        self._build_ui()

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TButton", padding=5, font=("Segoe UI", 9, "bold"))
        style.configure("TLabel", font=("Segoe UI", 9))
        style.configure("Header.TLabel", font=("Segoe UI", 11, "bold"))
        style.configure("Treeview", font=("Consolas", 9), rowheight=24)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

    def _build_ui(self):
        # Frame Superior: Configurações do Alvo
        top_frame = ttk.LabelFrame(self.root, text=" Configuração do Alvo ", padding=10)
        top_frame.pack(fill="x", padx=10, pady=8)

        # Linha 1: Alvo e Perfil
        ttk.Label(top_frame, text="Alvo (IP/Domínio):").grid(row=0, column=0, sticky="w", padx=5, pady=5)
        self.target_entry = ttk.Entry(top_frame, width=28, font=("Consolas", 10))
        self.target_entry.insert(0, "scanme.nmap.org")
        self.target_entry.grid(row=0, column=1, sticky="w", padx=5, pady=5)

        ttk.Label(top_frame, text="Perfil:").grid(row=0, column=2, sticky="w", padx=5, pady=5)
        self.profile_var = tk.StringVar(value="Portas Comuns (Top 25)")
        self.profile_combo = ttk.Combobox(
            top_frame, textvariable=self.profile_var, state="readonly", width=25,
            values=[
                "Portas Comuns (Top 25)",
                "Varredura Rápida (1-1024)",
                "Intervalo Personalizado",
                "Todas as Portas (1-65535)"
            ]
        )
        self.profile_combo.grid(row=0, column=3, sticky="w", padx=5, pady=5)
        self.profile_combo.bind("<<ComboboxSelected>>", self._on_profile_change)

        # Linha 2: Intervalo de Portas, Threads e Timeout
        ttk.Label(top_frame, text="Portas (ex: 1-1000):").grid(row=1, column=0, sticky="w", padx=5, pady=5)
        self.ports_entry = ttk.Entry(top_frame, width=28, font=("Consolas", 10))
        self.ports_entry.insert(0, ",".join(map(str, COMMON_PORTS.keys())))
        self.ports_entry.config(state="disabled")
        self.ports_entry.grid(row=1, column=1, sticky="w", padx=5, pady=5)

        params_frame = ttk.Frame(top_frame)
        params_frame.grid(row=1, column=2, columnspan=2, sticky="w", padx=5, pady=5)

        ttk.Label(params_frame, text="Threads:").pack(side="left")
        self.threads_spin = ttk.Spinbox(params_frame, from_=1, to=500, width=6)
        self.threads_spin.set(100)
        self.threads_spin.pack(side="left", padx=(2, 12))

        ttk.Label(params_frame, text="Timeout (s):").pack(side="left")
        self.timeout_spin = ttk.Spinbox(params_frame, from_=0.1, to=10.0, increment=0.1, width=6)
        self.timeout_spin.set(1.0)
        self.timeout_spin.pack(side="left", padx=2)

        # Botões de Ação
        btn_frame = ttk.Frame(self.root)
        btn_frame.pack(fill="x", padx=10, pady=2)

        self.scan_btn = ttk.Button(btn_frame, text="▶ Iniciar Scan", command=self.start_scan)
        self.scan_btn.pack(side="left", padx=2)

        self.stop_btn = ttk.Button(btn_frame, text="■ Parar", command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=2)

        self.export_btn = ttk.Button(btn_frame, text="💾 Exportar TXT", command=self.export_results)
        self.export_btn.pack(side="right", padx=2)

        self.clear_btn = ttk.Button(btn_frame, text="Limpar", command=self.clear_results)
        self.clear_btn.pack(side="right", padx=2)

        # Barra de Progresso
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(self.root, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill="x", padx=10, pady=6)

        # Abas de Resultados (Tabela e Saída estilo Terminal)
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=5)

        # Aba 1: Tabela (Treeview)
        tab_table = ttk.Frame(self.notebook)
        self.notebook.add(tab_table, text="Portas Abertas")

        columns = ("port", "proto", "state", "service", "banner")
        self.tree = ttk.Treeview(tab_table, columns=columns, show="headings")
        self.tree.heading("port", text="Porta")
        self.tree.heading("proto", text="Protocolo")
        self.tree.heading("state", text="Estado")
        self.tree.heading("service", text="Serviço")
        self.tree.heading("banner", text="Banner / Versão")

        self.tree.column("port", width=70, anchor="center")
        self.tree.column("proto", width=75, anchor="center")
        self.tree.column("state", width=85, anchor="center")
        self.tree.column("service", width=110, anchor="w")
        self.tree.column("banner", width=380, anchor="w")

        scrollbar_tree = ttk.Scrollbar(tab_table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar_tree.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar_tree.pack(side="right", fill="y")

        # Aba 2: Saída Bruta (Estilo Nmap CLI)
        tab_raw = ttk.Frame(self.notebook)
        self.notebook.add(tab_raw, text="Saída Nmap (Console)")

        self.console_text = scrolledtext.ScrolledText(
            tab_raw, bg="#1e1e1e", fg="#d4d4d4", font=("Consolas", 10), state="disabled"
        )
        self.console_text.pack(fill="both", expand=True)

        # Barra de Status
        self.status_var = tk.StringVar(value="Pronto.")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, relief="sunken", anchor="w", padding=3)
        status_bar.pack(fill="x", side="bottom")

    def _on_profile_change(self, event=None):
        profile = self.profile_var.get()
        self.ports_entry.config(state="normal")
        self.ports_entry.delete(0, tk.END)

        if profile == "Portas Comuns (Top 25)":
            self.ports_entry.insert(0, ",".join(map(str, COMMON_PORTS.keys())))
            self.ports_entry.config(state="disabled")
        elif profile == "Varredura Rápida (1-1024)":
            self.ports_entry.insert(0, "1-1024")
            self.ports_entry.config(state="disabled")
        elif profile == "Todas as Portas (1-65535)":
            self.ports_entry.insert(0, "1-65535")
            self.ports_entry.config(state="disabled")
        else:
            self.ports_entry.insert(0, "1-1000")

    def _parse_ports(self, port_str):
        ports = set()
        for part in port_str.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                start, end = map(int, part.split("-"))
                if start < 1 or end > 65535 or start > end:
                    raise ValueError("Intervalo de portas inválido.")
                ports.update(range(start, end + 1))
            else:
                p = int(part)
                if p < 1 or p > 65535:
                    raise ValueError("Porta fora do intervalo (1-65535).")
                ports.add(p)
        return sorted(list(ports))

    def _log_console(self, text):
        self.console_text.config(state="normal")
        self.console_text.insert(tk.END, text + "\n")
        self.console_text.see(tk.END)
        self.console_text.config(state="disabled")

    def clear_results(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.console_text.config(state="normal")
        self.console_text.delete("1.0", tk.END)
        self.console_text.config(state="disabled")
        self.progress_var.set(0)
        self.status_var.set("Pronto.")

    def _grab_banner(self, sock, port):
        try:
            # Envia requisição HTTP básica caso seja porta web
            if port in (80, 8080, 8000):
                sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            # Pega apenas a primeira linha limpa do banner
            first_line = banner.splitlines()[0] if banner else ""
            return first_line[:80]
        except Exception:
            return ""

    def _scan_port(self, ip, port, timeout):
        if self.stop_event.is_set():
            return None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                result = s.connect_ex((ip, port))
                if result == 0:
                    try:
                        service = COMMON_PORTS.get(port) or socket.getservbyport(port, "tcp")
                    except OSError:
                        service = "desconhecido"
                    banner = self._grab_banner(s, port)
                    return (port, "tcp", "aberta", service, banner)
        except Exception:
            pass
        return None

    def start_scan(self):
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning("Aviso", "Informe um IP ou domínio válido.")
            return

        try:
            ports = self._parse_ports(self.ports_entry.get())
            threads = int(self.threads_spin.get())
            timeout = float(self.timeout_spin.get())
        except ValueError as e:
            messagebox.showerror("Erro de Parâmetro", f"Verifique os valores inseridos: {e}")
            return

        self.clear_results()
        self.is_scanning = True
        self.stop_event.clear()
        self.scan_btn.config(state="disabled")
        self.stop_btn.config(state="normal")

        threading.Thread(
            target=self._run_scan_thread,
            args=(target, ports, threads, timeout),
            daemon=True
        ).start()

    def stop_scan(self):
        if self.is_scanning:
            self.stop_event.set()
            self.status_var.set("Interrompendo varredura...")

    def _run_scan_thread(self, target, ports, max_threads, timeout):
        start_time = datetime.now()
        self.root.after(0, self.status_var.set, f"Resolvendo host {target}...")

        try:
            ip = socket.gethostbyname(target)
        except socket.gaierror:
            self.root.after(0, messagebox.showerror, "Erro de DNS", f"Não foi possível resolver: {target}")
            self.root.after(0, self._finish_scan, None)
            return

        header = (
            f"Iniciando PyNmap em {start_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"Relatório de scan para {target} ({ip})\n"
            f"Varrendo {len(ports)} porta(s) com {max_threads} threads...\n"
            f"{'-'*65}\n"
            f"{'PORTA':<10} {'ESTADO':<10} {'SERVIÇO':<15} {'BANNER'}\n"
            f"{'-'*65}"
        )
        self.root.after(0, self._log_console, header)

        total_ports = len(ports)
        completed = 0
        open_count = 0

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {executor.submit(self._scan_port, ip, port, timeout): port for port in ports}

            for future in as_completed(futures):
                if self.stop_event.is_set():
                    executor.shutdown(wait=False, cancel_futures=True)
                    break

                completed += 1
                res = future.result()

                if res:
                    open_count += 1
                    port, proto, state, service, banner = res
                    self.root.after(0, self.tree.insert, "", tk.END, values=res)
                    line = f"{f'{port}/{proto}':<10} {state:<10} {service:<15} {banner}"
                    self.root.after(0, self._log_console, line)

                if completed % 10 == 0 or completed == total_ports:
                    pct = (completed / total_ports) * 100
                    self.root.after(0, self.progress_var.set, pct)
                    self.root.after(
                        0, self.status_var.set,
                        f"Escaneando {ip}... {completed}/{total_ports} portas ({open_count} abertas)"
                    )

        elapsed = (datetime.now() - start_time).total_seconds()
        status_msg = "Interrompido pelo usuário." if self.stop_event.is_set() else "Concluído."
        footer = (
            f"{'-'*65}\n"
            f"PyNmap finalizado ({status_msg}): 1 endereço IP escaneado em {elapsed:.2f} segundos.\n"
            f"Total de portas abertas encontradas: {open_count}"
        )
        self.root.after(0, self._log_console, footer)
        self.root.after(0, self._finish_scan, f"Scan finalizado em {elapsed:.2f}s | {open_count} porta(s) aberta(s).")

    def _finish_scan(self, final_status):
        self.is_scanning = False
        self.scan_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        if final_status:
            self.status_var.set(final_status)
        else:
            self.status_var.set("Pronto.")

    def export_results(self):
        content = self.console_text.get("1.0", tk.END).strip()
        if not content:
            messagebox.showinfo("Exportar", "Não há resultados para exportar.")
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Arquivo de Texto", "*.txt")],
            title="Salvar Relatório PyNmap"
        )
        if file_path:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(content)
            messagebox.showinfo("Sucesso", "Relatório salvo com sucesso!")

if __name__ == "__main__":
    root = tk.Tk()
    app = PyNmapGUI(root)
    root.mainloop()