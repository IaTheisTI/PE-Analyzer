import tkinter as tk
from tkinter import ttk, messagebox
from parserexe.core.analyzers.disassembler import Disassembler

class DisassemblyView:
    def __init__(self, parent):
        self.title = "Дизассемблер"
        self.frame = ttk.Frame(parent)
        self.current_pe = None
        self._setup_ui()

    def _setup_ui(self):
        control_frame = ttk.LabelFrame(self.frame, text="Настройки")
        control_frame.pack(fill=tk.X, padx=5, pady=5)

        categories_frame = ttk.Frame(control_frame)
        categories_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(categories_frame, text="Категории:").pack(side=tk.LEFT, padx=5)

        self.category_vars = {}
        categories = [
            ('1', 'Управление памятью'),
            ('2', 'Арифметика'),
            ('3', 'Загрузка переменных'),
            ('4', 'Ветвление'),
            ('5', 'Циклы'),
            ('6', 'Переходы'),
            ('7', 'Все инструкции')
        ]

        for num, name in categories:
            var = tk.BooleanVar(value=(num == '7'))
            cb = ttk.Checkbutton(categories_frame, text=name, variable=var)
            cb.pack(side=tk.LEFT, padx=5)
            self.category_vars[num] = var

        lines_frame = ttk.Frame(control_frame)
        lines_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(lines_frame, text="Максимальное количество строк:").pack(side=tk.LEFT, padx=5)
        self.max_lines = ttk.Spinbox(lines_frame, from_=10, to=10000, width=10)
        self.max_lines.set(500)
        self.max_lines.pack(side=tk.LEFT, padx=5)

        self.analyze_btn = ttk.Button(control_frame, text="Анализировать", command=self.analyze)
        self.analyze_btn.pack(pady=10)

        result_frame = ttk.LabelFrame(self.frame, text="Результаты дизассемблирования")
        result_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        columns = ("address", "machine_code", "mnemonic", "operands", "categories")
        self.tree = ttk.Treeview(result_frame, columns=columns, show="headings", height=20)

        self.tree.heading("address", text="Адрес")
        self.tree.heading("machine_code", text="Машинный код")
        self.tree.heading("mnemonic", text="Инструкция")
        self.tree.heading("operands", text="Операнды")
        self.tree.heading("categories", text="Категории")

        self.tree.column("address", width=100, anchor="w")
        self.tree.column("machine_code", width=150, anchor="w")
        self.tree.column("mnemonic", width=100, anchor="w")
        self.tree.column("operands", width=200, anchor="w")
        self.tree.column("categories", width=200, anchor="w")

        vsb = ttk.Scrollbar(result_frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(result_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        hsb.pack(side=tk.BOTTOM, fill=tk.X)

        self.status_label = ttk.Label(self.frame, text="", relief=tk.SUNKEN)
        self.status_label.pack(side=tk.BOTTOM, fill=tk.X)

    def update_content(self, pe):
        self.current_pe = pe

    def analyze(self):
        if not self.current_pe:
            messagebox.showwarning("Внимание", "Сначала загрузите PE файл")
            return

        selected = [num for num, var in self.category_vars.items() if var.get()]
        if not selected:
            messagebox.showwarning("Внимание", "Выберите хотя бы одну категорию")
            return

        try:
            max_lines = int(self.max_lines.get())
            if max_lines < 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Ошибка", "Введите корректное количество строк")
            return

        text_section = None
        for section in self.current_pe.sections:
            if section['name'].strip('\x00').lower() == '.text':
                text_section = section
                break

        if not text_section:
            messagebox.showerror("Ошибка", "Секция .text не найдена")
            return


        disassembler = Disassembler(self.current_pe.data)

        instructions, total = disassembler.disassemble_section(
            text_section['pointer_to_raw_data'],
            text_section['size_of_raw_data'],
            selected,
            max_lines
        )

        for item in self.tree.get_children():
            self.tree.delete(item)

        for instr in instructions:
            self.tree.insert("", "end", values=(
                instr.address,
                instr.machine_code,
                instr.mnemonic,
                instr.operands,
                ", ".join(instr.categories)
            ))

        self.status_label.config(text=f"Найдено инструкций: {total} | Показано: {len(instructions)}")