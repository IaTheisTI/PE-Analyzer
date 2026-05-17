import tkinter as tk
from tkinter import ttk


class ExportsView:
    def __init__(self, parent):
        self.title = "Экспорт"
        self.frame = ttk.Frame(parent)
        self._setup_ui()

    def _setup_ui(self):
        columns = ("ordinal", "name", "rva", "forwarder")

        self.tree = ttk.Treeview(self.frame, columns=columns, show="headings", height=20)

        self.tree.heading("ordinal", text="Ординал")
        self.tree.heading("name", text="Имя функции")
        self.tree.heading("rva", text="RVA")
        self.tree.heading("forwarder", text="Форвардер")

        self.tree.column("ordinal", width=80, anchor="center")
        self.tree.column("name", width=350, anchor="w")
        self.tree.column("rva", width=120, anchor="center")
        self.tree.column("forwarder", width=300, anchor="w")

        vsb = ttk.Scrollbar(self.frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(self.frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        hsb.pack(side=tk.BOTTOM, fill=tk.X)

        self.stats_label = ttk.Label(self.frame, text="", relief=tk.SUNKEN)
        self.stats_label.pack(side=tk.BOTTOM, fill=tk.X)

    def update_content(self, pe):
        for item in self.tree.get_children():
            self.tree.delete(item)

        exports = pe.exports
        if not exports:
            self.stats_label.config(text="Таблица экспорта отсутствует или файл не является DLL")
            return

        self.stats_label.config(text=f"DLL: {exports.get('dll_name', 'Unknown')} | "
                                     f"Функций: {exports.get('num_functions', 0)} | "
                                     f"С именами: {exports.get('num_names', 0)}")

        functions = exports.get('functions', [])
        for func in functions[:1000]:
            forwarder = func.get('forwarder_name', '') if func.get('is_forwarder') else ''
            self.tree.insert("", "end", values=(
                func.get('ordinal', 'N/A'),
                func.get('name', 'Unknown'),
                hex(func.get('rva', 0)),
                forwarder
            ))

        if len(functions) > 1000:
            self.tree.insert("", "end", values=("...", f"... и {len(functions) - 1000} других", "...", "..."))