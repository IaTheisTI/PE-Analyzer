import tkinter as tk
from tkinter import ttk, messagebox


class StatisticsView:
    def __init__(self, parent):
        self.title = "Статистика"
        self.frame = ttk.Frame(parent)
        self.current_pe = None
        self._setup_ui()

    def _setup_ui(self):
        canvas = tk.Canvas(self.frame)
        scrollbar = ttk.Scrollbar(self.frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)

        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.content_frame = scrollable_frame

        self.refresh_btn = ttk.Button(self.content_frame, text="Обновить статистику", command=self.update_stats)
        self.refresh_btn.pack(pady=10)

        self.result_text = tk.Text(self.content_frame, wrap=tk.WORD, height=30, font=('Courier New', 10))
        self.result_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    def update_content(self, pe):
        self.current_pe = pe
        self.update_stats()

    def update_stats(self):
        if not self.current_pe:
            self.result_text.delete(1.0, tk.END)
            self.result_text.insert(1.0, "Загрузите PE файл для анализа")
            return

        self.result_text.delete(1.0, tk.END)

        try:
            from parserexe.core.analyzers.statistics import StatisticsAnalyzer
            stats = StatisticsAnalyzer(self.current_pe)
            summary = stats.get_summary()

            output = []
            output.append("=" * 70)
            output.append("АНАЛИЗ PE ФАЙЛА")
            output.append("=" * 70)

            output.append("\n1. ОБЩАЯ ИНФОРМАЦИЯ")
            output.append("-" * 40)
            output.append(f"Файл: {self.current_pe.filepath}")
            output.append(f"Размер: {summary['file_size']:,} байт")
            output.append(f"Количество секций: {summary['sections_count']}")
            output.append(f"64-битный: {'Да' if summary['is_64bit'] else 'Нет'}")
            output.append(f"Точка входа: {summary['entry_point']}")

            output.append("\n2. АНАЛИЗ ЭНТРОПИИ СЕКЦИЙ")
            output.append("-" * 40)
            output.append("(Энтропия > 7.5 может указывать на упаковку/шифрование)")
            output.append("")

            for ent in summary['entropy_analysis']:
                packed = "ВОЗМОЖНО УПАКОВАНО" if ent['is_packed'] else "✓ Нормально"
                bar = " " * int(ent['entropy']) + " " * (8 - int(ent['entropy']))
                output.append(f"{ent['name']:12} [{bar}] {ent['entropy']:.3f} - {packed}")

            imports = self.current_pe.imports
            if imports:
                total_funcs = sum(len(imp['functions']) for imp in imports)
                output.append("\n3. ИНФОРМАЦИЯ ОБ ИМПОРТЕ")
                output.append("-" * 40)
                output.append(f"Всего DLL: {len(imports)}")
                output.append(f"Всего функций: {total_funcs}")
                output.append("\nИспользуемые DLL:")
                for imp in imports[:10]:
                    output.append(f"  • {imp['dll_name']} ({len(imp['functions'])} функций)")
                if len(imports) > 10:
                    output.append(f"  • ... и {len(imports) - 10} других")

            exports = self.current_pe.exports
            if exports:
                output.append("\n4. ИНФОРМАЦИЯ ОБ ЭКСПОРТЕ")
                output.append("-" * 40)
                output.append(f"DLL: {exports.get('dll_name', 'Unknown')}")
                output.append(f"Всего функций: {exports.get('num_functions', 0)}")
                output.append(f"Функций с именами: {exports.get('num_names', 0)}")

            output.append("\n5. АНАЛИЗ СЕКЦИЙ")
            output.append("-" * 40)
            total_raw = sum(s['size_of_raw_data'] for s in self.current_pe.sections)
            output.append(f"Общий размер в файле: {total_raw:,} байт")
            output.append(f"Размер в памяти: {self.current_pe.optional_header.get('size_of_image', 0):,} байт")

            executable_sections = [s for s in self.current_pe.sections if 'CODE' in s.get('characteristics_flags', [])]
            if executable_sections:
                output.append(f"\nИсполняемые секции: {', '.join(s['name'] for s in executable_sections)}")

            output.append("\n" + "=" * 70)

            self.result_text.insert(1.0, "\n".join(output))

        except Exception as e:
            self.result_text.insert(1.0, f"Ошибка при сборе статистики: {e}")