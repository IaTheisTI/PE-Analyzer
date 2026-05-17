import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import os

from parserexe.core.pe_file import PeFile

from parserexe.gui.widgets.headers_view import HeadersView
from parserexe.gui.widgets.sections_view import SectionsView
from parserexe.gui.widgets.imports_view import ImportsView
from parserexe.gui.widgets.exports_view import ExportsView
from parserexe.gui.widgets.strings_view import StringsView
from parserexe.gui.widgets.disassembly_view import DisassemblyView
from parserexe.gui.widgets.statistics_view import StatisticsView
from parserexe.gui.widgets.hex_viewer import HexViewer


class MainWindow:

    def __init__(self, root):
        self.root = root
        self.root.title("PE Файл Анализатор")
        self.root.geometry("1200x800")

        self.current_pe = None
        self.current_filepath = None

        self._setup_toolbar()
        self._setup_notebook()
        self._setup_statusbar()

    def _setup_toolbar(self):
        toolbar = ttk.Frame(self.root)
        toolbar.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)

        open_btn = ttk.Button(toolbar, text="Открыть PE файл", command=self.open_file)
        open_btn.pack(side=tk.LEFT, padx=5)

        refresh_btn = ttk.Button(toolbar, text="Обновить", command=self.refresh_all)
        refresh_btn.pack(side=tk.LEFT, padx=5)

        ttk.Separator(toolbar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=10, pady=5)

        self.file_label = ttk.Label(toolbar, text="Файл не загружен")
        self.file_label.pack(side=tk.LEFT, padx=10)

    def _setup_notebook(self):
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        self.tabs = {
            'headers': HeadersView(self.notebook),
            'sections': SectionsView(self.notebook),
            'imports': ImportsView(self.notebook),
            'exports': ExportsView(self.notebook),
            'strings': StringsView(self.notebook),
            'disassembly': DisassemblyView(self.notebook),
            'statistics': StatisticsView(self.notebook),
            'hex': HexViewer(self.notebook)
        }

        for name, view in self.tabs.items():
            self.notebook.add(view.frame, text=view.title)

    def _setup_statusbar(self):
        self.statusbar = ttk.Frame(self.root)
        self.statusbar.pack(side=tk.BOTTOM, fill=tk.X)

        self.status_label = ttk.Label(self.statusbar, text="Готов", relief=tk.SUNKEN)
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.progress = ttk.Progressbar(self.statusbar, mode='indeterminate', length=100)
        self.progress.pack(side=tk.RIGHT, padx=5)

    def open_file(self):
        filepath = filedialog.askopenfilename(
            title="Выберите PE файл",
            filetypes=[
                ("Исполняемые файлы", "*.exe"),
                ("Библиотеки", "*.dll"),
                ("Драйверы", "*.sys"),
                ("Все файлы", "*.*")
            ]
        )

        if not filepath:
            return

        self.load_file(filepath)

    def load_file(self, filepath):
        try:
            self.status_label.config(text=f"Загрузка: {os.path.basename(filepath)}")
            self.progress.start()
            self.root.update()

            self.current_pe = PeFile(filepath).load()
            self.current_filepath = filepath

            self.file_label.config(text=f"📄 {os.path.basename(filepath)}")
            self.root.title(f"PE Файл Анализатор - {os.path.basename(filepath)}")

            self.refresh_all()

            self.progress.stop()
            self.status_label.config(
                text=f"Готов: {os.path.basename(filepath)} (Размер: {self.current_pe.info()['size']:,} байт)")

            messagebox.showinfo("Успех",
                                f"Файл успешно загружен!\n\n{os.path.basename(filepath)}\nРазмер: {self.current_pe.info()['size']:,} байт")

        except Exception as e:
            self.progress.stop()
            self.status_label.config(text="Ошибка загрузки")
            messagebox.showerror("Ошибка", f"Не удалось загрузить файл:\n\n{str(e)}")

    def refresh_all(self):
        if not self.current_pe:
            messagebox.showwarning("Внимание", "Сначала загрузите PE файл")
            return

        self.status_label.config(text="Обновление данных...")
        self.root.update()

        for name, view in self.tabs.items():
            if hasattr(view, 'update_content'):
                view.update_content(self.current_pe)

        self.status_label.config(text="Данные обновлены")