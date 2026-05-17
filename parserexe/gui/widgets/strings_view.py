import tkinter as tk
from tkinter import ttk, messagebox


class StringsView:
    def __init__(self, parent):
        self.title = "Текстовые строки"
        self.frame = ttk.Frame(parent)
        self.current_pe = None
        self._setup_ui()

    def _setup_ui(self):
        control_frame = ttk.Frame(self.frame)
        control_frame.pack(fill=tk.X, padx=5, pady=5)

        ttk.Label(control_frame, text="Секция:").pack(side=tk.LEFT, padx=5)
        self.section_combo = ttk.Combobox(control_frame, state="readonly", width=20)
        self.section_combo.pack(side=tk.LEFT, padx=5)

        ttk.Label(control_frame, text="Мин. длина:").pack(side=tk.LEFT, padx=5)
        self.min_length = ttk.Spinbox(control_frame, from_=3, to=20, width=5)
        self.min_length.set(4)
        self.min_length.pack(side=tk.LEFT, padx=5)

        ttk.Label(control_frame, text="Макс. строк:").pack(side=tk.LEFT, padx=5)
        self.max_results = ttk.Spinbox(control_frame, from_=10, to=500, width=8)
        self.max_results.set(100)
        self.max_results.pack(side=tk.LEFT, padx=5)

        self.search_btn = ttk.Button(control_frame, text="Поиск", command=self.search_strings)
        self.search_btn.pack(side=tk.LEFT, padx=10)

        self.strings_notebook = ttk.Notebook(self.frame)
        self.strings_notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        self.ascii_frame = ttk.Frame(self.strings_notebook)
        self.strings_notebook.add(self.ascii_frame, text="ASCII строки")

        self.ascii_tree = ttk.Treeview(self.ascii_frame, columns=("index", "length", "string"), show="headings")
        self.ascii_tree.heading("index", text="#")
        self.ascii_tree.heading("length", text="Длина")
        self.ascii_tree.heading("string", text="Строка")
        self.ascii_tree.column("index", width=50)
        self.ascii_tree.column("length", width=80)
        self.ascii_tree.column("string", width=500)

        ascii_vsb = ttk.Scrollbar(self.ascii_frame, orient="vertical", command=self.ascii_tree.yview)
        self.ascii_tree.configure(yscrollcommand=ascii_vsb.set)
        self.ascii_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ascii_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        self.unicode_frame = ttk.Frame(self.strings_notebook)
        self.strings_notebook.add(self.unicode_frame, text="Unicode строки")

        self.unicode_tree = ttk.Treeview(self.unicode_frame, columns=("index", "length", "string"), show="headings")
        self.unicode_tree.heading("index", text="#")
        self.unicode_tree.heading("length", text="Длина")
        self.unicode_tree.heading("string", text="Строка")
        self.unicode_tree.column("index", width=50)
        self.unicode_tree.column("length", width=80)
        self.unicode_tree.column("string", width=500)

        unicode_vsb = ttk.Scrollbar(self.unicode_frame, orient="vertical", command=self.unicode_tree.yview)
        self.unicode_tree.configure(yscrollcommand=unicode_vsb.set)
        self.unicode_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        unicode_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        self.status_label = ttk.Label(self.frame, text="", relief=tk.SUNKEN)
        self.status_label.pack(side=tk.BOTTOM, fill=tk.X)

    def update_content(self, pe):
        self.current_pe = pe

        sections = [f"{i}: {s['name']}" for i, s in enumerate(pe.sections)]
        self.section_combo['values'] = sections
        if sections:
            self.section_combo.current(0)

    def search_strings(self):
        if not self.current_pe:
            messagebox.showwarning("Внимание", "Сначала загрузите PE файл")
            return

        try:
            section_index = self.section_combo.current()
            min_len = int(self.min_length.get())
            max_res = int(self.max_results.get())

            if section_index < 0:
                messagebox.showwarning("Внимание", "Выберите секцию")
                return

            from parserexe.core.analyzers.string_analyzer import StringAnalyzer
            analyzer = StringAnalyzer(self.current_pe.data, self.current_pe.sections)
            ascii_strings, unicode_strings = analyzer.extract_strings(section_index, min_len, max_res)

            for item in self.ascii_tree.get_children():
                self.ascii_tree.delete(item)
            for item in self.unicode_tree.get_children():
                self.unicode_tree.delete(item)

            for i, s in enumerate(ascii_strings, 1):
                display = s[:100] + "..." if len(s) > 100 else s
                self.ascii_tree.insert("", "end", values=(i, len(s), display))

            for i, s in enumerate(unicode_strings, 1):
                display = s[:100] + "..." if len(s) > 100 else s
                self.unicode_tree.insert("", "end", values=(i, len(s), display))

            self.status_label.config(text=f"Найдено: ASCII={len(ascii_strings)}, Unicode={len(unicode_strings)}")

        except ValueError as e:
            messagebox.showerror("Ошибка", f"Неверные параметры: {e}")
        except Exception as e:
            messagebox.showerror("Ошибка", f"Ошибка поиска: {e}")