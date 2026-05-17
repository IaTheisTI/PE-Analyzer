import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from parserexe.core.pe_file import PeFile

def print_menu():
    print("\n┌────────────────────────────────────────────────────────────────┐")
    print("│ 1. Информация о файле (заголовки)                              │")
    print("│ 2. Секции                                                      │")
    print("│ 3. Таблица импорта (какие DLL и функции использует)            │")
    print("│ 4. Таблица экспорта (какие функции предоставляет)              │")
    print("│ 5. Поиск текстовых строк (ASCII/Unicode)                       │")
    print("│ 6. Дизассемблирование (анализ кода)                            │")
    print("│ 7. Статистический анализ (энтропия, частоты)                   │")
    print("│ 0. Выход                                                       │")
    print("└────────────────────────────────────────────────────────────────┘")


def print_file_info(pe: PeFile):
    print("\n" + "=" * 70)
    print("ИНФОРМАЦИЯ О ФАЙЛЕ")
    print("=" * 70)

    info = pe.info()
    print(f"  Файл: {info['filepath']}")
    print(f"  Размер: {info['size']:,} байт")
    print(f"  Архитектура: {info['machine']}")
    print(f"  Секций: {info['sections_count']}")
    print(f"  Точка входа (RVA): {info['entry_point_rva']}")
    print(f"  Дата сборки: {info['timestamp']}")
    print(f"  64-битный: {'Да' if info['is_64bit'] else 'Нет'}")

    if pe.optional_header:
        print(f"\n  Optional Header:")
        print(f"    Image Base: {hex(pe.optional_header.get('image_base', 0))}")
        print(f"    Section Alignment: {hex(pe.optional_header.get('section_alignment', 0))}")
        print(f"    File Alignment: {hex(pe.optional_header.get('file_alignment', 0))}")
        print(f"    Subsystem: {pe.optional_header.get('subsystem', 0)}")


def print_sections(pe: PeFile):
    print("\n" + "=" * 70)
    print("СЕКЦИИ")
    print("=" * 70)

    print(f"\n  {'#':<3} {'Имя':<10} {'Вирт. адрес':<12} {'Вирт. размер':<12} {'Смещение':<12} {'Размер':<10}")
    print(f"  {'-' * 3} {'-' * 10} {'-' * 12} {'-' * 12} {'-' * 12} {'-' * 10}")

    for section in pe.sections:
        print(f"  {section['index']:<3} {section['name']:<10} {hex(section['virtual_address']):<12} "
              f"{hex(section['virtual_size']):<12} {hex(section['pointer_to_raw_data']):<12} "
              f"{hex(section['size_of_raw_data']):<10}")


def print_imports(pe: PeFile):
    print("\n" + "=" * 70)
    print("ТАБЛИЦА ИМПОРТА")
    print("=" * 70)

    imports = pe.imports
    if not imports:
        print("  Таблица импорта отсутствует.")
        return

    total_functions = 0
    for imp in imports:
        print(f"\n  {imp['dll_name']}")
        for func in imp['functions'][:20]:
            print(f"      ├─ {func['name']}")
        if len(imp['functions']) > 20:
            print(f"      └─ ... и {len(imp['functions']) - 20} других")
        total_functions += len(imp['functions'])

    print(f"\n  Всего DLL: {len(imports)}")
    print(f"  Всего функций: {total_functions}")


def print_exports(pe: PeFile):
    print("\n" + "=" * 70)
    print("ТАБЛИЦА ЭКСПОРТА")
    print("=" * 70)

    exports = pe.exports
    if not exports:
        print("  Таблица экспорта отсутствует или файл не является DLL.")
        return

    print(f"\n  DLL: {exports.get('dll_name', 'Unknown')}")
    print(f"  Всего функций: {exports.get('num_functions', 0)}")
    print(f"  Функций с именами: {exports.get('num_names', 0)}")
    print(f"  Базовый ординал: {exports.get('base_ordinal', 0)}")

    functions = exports.get('functions', [])
    if functions:
        print(f"\n  Экспортируемые функции (первые 20):")
        for func in functions[:20]:
            if func.get('is_forwarder'):
                print(f"      ├─ {func['name']} -> {func['forwarder_name']} (форвардер)")
            else:
                print(f"      ├─ {func['name']} (ординал: {func['ordinal']}, RVA: {hex(func['rva'])})")

        if len(functions) > 20:
            print(f"      └─ ... и {len(functions) - 20} других")


def print_strings(pe: PeFile):
    print("\n" + "=" * 70)
    print("ПОИСК ТЕКСТОВЫХ СТРОК")
    print("=" * 70)

    print("\n  Доступные секции:")
    for i, section in enumerate(pe.sections):
        print(f"    {i}. {section['name']} (размер: {section['size_of_raw_data']} байт)")

    try:
        choice = int(input("\n  Выберите номер секции: "))
        if not 0 <= choice < len(pe.sections):
            print("  Неверный выбор.")
            return

        max_results = int(input("  Сколько строк вывести (0 для всех): "))
        if max_results < 0:
            print("  Число должно быть положительным.")
            return

        analyzer = pe.get_string_analyzer()
        ascii_strings, unicode_strings = analyzer.extract_strings(choice, 4, max_results if max_results > 0 else None)

        print(f"\n  ASCII строки ({len(ascii_strings)}):")
        for i, s in enumerate(ascii_strings[:20], 1):
            preview = s[:80] + "..." if len(s) > 80 else s
            print(f"    {i}. {preview}")

        print(f"\n  Unicode строки ({len(unicode_strings)}):")
        for i, s in enumerate(unicode_strings[:20], 1):
            preview = s[:80] + "..." if len(s) > 80 else s
            print(f"    {i}. {preview}")

        if max_results == 0:
            print(f"\n  Всего найдено: ASCII={len(ascii_strings)}, Unicode={len(unicode_strings)}")

    except ValueError:
        print("  Ошибка: введите число.")


def print_disassembly(pe: PeFile):
    print("\n" + "=" * 70)
    print("ДИЗАССЕМБЛИРОВАНИЕ")
    print("=" * 70)

    print("\n  Категории инструкций:")
    print("    1. Управление памятью")
    print("    2. Арифметика")
    print("    3. Загрузка переменных")
    print("    4. Ветвление")
    print("    5. Циклы")
    print("    6. Переходы")
    print("    7. Все инструкции")

    selected = input("\n  Выберите категории (через запятую, например 1,2,3): ").strip().split(',')
    selected = [s.strip() for s in selected if s.strip() in '1234567']

    if not selected:
        print("  Категории не выбраны.")
        return

    try:
        max_lines = int(input("  Сколько строк вывести (0 для всех): "))
        if max_lines < 0:
            print("  Число должно быть положительным.")
            return
    except ValueError:
        print("  Ошибка: введите число.")
        return

    text_section = None
    for section in pe.sections:
        if section['name'].strip('\x00').lower() == '.text':
            text_section = section
            break

    if not text_section:
        print("  Секция .text не найдена.")
        return

    disassembler = pe.get_disassembler()
    instructions, total = disassembler.disassemble_section(
        text_section['pointer_to_raw_data'],
        text_section['size_of_raw_data'],
        selected,
        max_lines if max_lines > 0 else 0
    )

    print(f"\n  Инструкции (показано {len(instructions)} из {total}):")
    print(f"  {'-' * 70}")

    for instr in instructions[:50]:
        print(
            f"  {instr.address:12} {instr.machine_code:20} {instr.mnemonic:8} {instr.operands:20} [{', '.join(instr.categories)}]")

    if len(instructions) > 50:
        print(f"\n  ... и {len(instructions) - 50} других инструкций")

    print(f"\n  Всего подходящих инструкций: {total}")


def print_statistics(pe: PeFile):
    print("\n" + "=" * 70)
    print("СТАТИСТИЧЕСКИЙ АНАЛИЗ")
    print("=" * 70)

    stats = pe.get_statistics()
    summary = stats.get_summary()

    print(f"\n  Общая информация:")
    print(f"    Размер файла: {summary['file_size']:,} байт")
    print(f"    Количество секций: {summary['sections_count']}")
    print(f"    64-битный: {'Да' if summary['is_64bit'] else 'Нет'}")
    print(f"    Точка входа: {summary['entry_point']}")

    print(f"\n  Энтропия секций ( >7.5 = вероятно упаковано):")
    for ent in summary['entropy_analysis']:
        packed = "УПАКОВАНО" if ent['is_packed'] else "✓ нормально"
        print(f"    {ent['name']:10} энтропия: {ent['entropy']:.3f} ({packed})")

    # Анализ импорта
    imports = pe.imports
    if imports:
        total_funcs = sum(len(imp['functions']) for imp in imports)
        print(f"\n  Импорт:")
        print(f"    Всего DLL: {len(imports)}")
        print(f"    Всего функций: {total_funcs}")
        print(f"    Наиболее используемые DLL:")
        for imp in imports[:5]:
            print(f"      - {imp['dll_name']} ({len(imp['functions'])} функций)")


def main():

    filepath = input("\nВведите путь к PE файлу: ").strip().strip('"').strip("'")

    if not os.path.exists(filepath):
        print(f"Ощибка: Файл не найден: {filepath}")
        return

    try:
        pe = PeFile(filepath).load()
        print("Файл успешно загружен!\n")
    except Exception as e:
        print(f"Ошибка загрузки: {e}")
        return

    while True:
        print_menu()
        choice = input("\nВыберите опцию: ").strip()

        if choice == '0':
            print("\nЗавершение программы!")
            break
        elif choice == '1':
            print_file_info(pe)
        elif choice == '2':
            print_sections(pe)
        elif choice == '3':
            print_imports(pe)
        elif choice == '4':
            print_exports(pe)
        elif choice == '5':
            print_strings(pe)
        elif choice == '6':
            print_disassembly(pe)
        elif choice == '7':
            print_statistics(pe)
        else:
            print("Неверный выбор. Попробуйте снова.")

        input("\nНажмите Enter для продолжения...")


if __name__ == "__main__":
    main()