import tkinter as tk
from tkinter import ttk


class ImportsView:
    def __init__(self, parent):
        self.title = "Импорт"
        self.frame = ttk.Frame(parent)
        self._setup_ui()

    def _setup_ui(self):
        top_frame = ttk.Frame(self.frame)
        top_frame.pack(fill=tk.X, padx=5, pady=5)

        ttk.Label(top_frame, text="Поиск:").pack(side=tk.LEFT, padx=5)
        self.search_var = tk.StringVar()
        self.search_var.trace('w', self.filter_tree)
        self.search_entry = ttk.Entry(top_frame, textvariable=self.search_var, width=30)
        self.search_entry.pack(side=tk.LEFT, padx=5)

        columns = ("dll", "function", "hint_ordinal")

        self.tree = ttk.Treeview(self.frame, columns=columns, show="headings", height=20)

        self.tree.heading("dll", text="DLL Библиотека")
        self.tree.heading("function", text="Функция")
        self.tree.heading("hint_ordinal", text="Hint/Ordinal")

        self.tree.column("dll", width=250, anchor="w")
        self.tree.column("function", width=400, anchor="w")
        self.tree.column("hint_ordinal", width=100, anchor="center")

        vsb = ttk.Scrollbar(self.frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(self.frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        hsb.pack(side=tk.BOTTOM, fill=tk.X)

        self.stats_label = ttk.Label(self.frame, text="", relief=tk.SUNKEN)
        self.stats_label.pack(side=tk.BOTTOM, fill=tk.X)

        self.all_data = []

    def update_content(self, pe):
        for item in self.tree.get_children():
            self.tree.delete(item)

        imports = pe.imports
        self.all_data = []

        if not imports:
            self.stats_label.config(text="Таблица импорта отсутствует")
            return

        total_functions = 0
        for imp in imports:
            dll_name = imp['dll_name']
            for func in imp['functions']:
                hint = f"Hint: {func.get('hint', 'N/A')}" if func.get(
                    'by_name') else f"Ordinal: {func.get('ordinal', 'N/A')}"
                self.all_data.append({
                    'dll': dll_name,
                    'function': func['name'],
                    'hint': hint
                })
                total_functions += 1

        for item in self.all_data:
            self.tree.insert("", "end", values=(item['dll'], item['function'], item['hint']))

        self.stats_label.config(text=f"Всего DLL: {len(imports)} | Всего функций: {total_functions}")

    def filter_tree(self, *args):
        search_text = self.search_var.get().lower()

        for item in self.tree.get_children():
            self.tree.delete(item)

        if not search_text:
            for item in self.all_data:
                self.tree.insert("", "end", values=(item['dll'], item['function'], item['hint']))
        else:
            for item in self.all_data:
                if (search_text in item['dll'].lower() or
                        search_text in item['function'].lower()):
                    self.tree.insert("", "end", values=(item['dll'], item['function'], item['hint']))