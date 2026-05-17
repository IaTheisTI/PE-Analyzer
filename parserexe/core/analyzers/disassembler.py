import struct
from dataclasses import dataclass
from typing import List, Dict, Tuple, Optional


@dataclass
class Instruction:
    address: str
    machine_code: str
    mnemonic: str
    operands: str
    categories: List[str]


class Disassembler:
    def __init__(self, data: bytes):
        self.data = data
        self.ip = 0

        self.categories = {
            '1': 'Управление памятью',
            '2': 'Арифметика',
            '3': 'Загрузка переменных',
            '4': 'Ветвление',
            '5': 'Циклы',
            '6': 'Переходы',
            '7': 'Все инструкции'
        }

        self.opcodes = {
            0x88: self._parse_mov, 0x89: self._parse_mov,
            0x8A: self._parse_mov, 0x8B: self._parse_mov,
            0x01: self._parse_add, 0x03: self._parse_add,
            0x29: self._parse_sub, 0x2B: self._parse_sub,
            0xE8: self._parse_call, 0xE9: self._parse_jmp,
            0xEB: self._parse_jmp_short, 0x75: self._parse_jcc,
            0x74: self._parse_jcc, 0x50: self._parse_push,
            0x58: self._parse_pop, 0xC3: self._parse_ret
        }

    def _read_byte(self) -> Optional[int]:
        if self.ip >= len(self.data):
            return None
        byte = self.data[self.ip]
        self.ip += 1
        return byte

    def _get_machine_code(self, start_ip: int, end_ip: int) -> str:
        bytes_list = []
        for i in range(start_ip, end_ip):
            if i < len(self.data):
                bytes_list.append(f"{self.data[i]:02X}")
            else:
                bytes_list.append("??")
        return " ".join(bytes_list)

    def _parse_mov(self) -> Tuple[str, str, List[str]]:
        modrm = self._read_byte()
        if modrm is None:
            return "MOV", "??", ["Управление памятью"]

        mod = (modrm & 0xC0) >> 6
        reg = (modrm & 0x38) >> 3
        rm = modrm & 0x07

        categories = ["Управление памятью"]
        if mod != 3:
            categories.append("Загрузка переменных")

        operands = f"R{reg}, R{rm}" if mod == 3 else f"R{reg}, [MEM]"
        return "MOV", operands, categories

    def _parse_add(self) -> Tuple[str, str, List[str]]:
        modrm = self._read_byte()
        if modrm is None:
            return "ADD", "??", ["Арифметика"]

        mod = (modrm & 0xC0) >> 6
        reg = (modrm & 0x38) >> 3
        rm = modrm & 0x07

        operands = f"R{reg}, R{rm}" if mod == 3 else f"R{reg}, [MEM]"
        return "ADD", operands, ["Арифметика"]

    def _parse_sub(self) -> Tuple[str, str, List[str]]:
        modrm = self._read_byte()
        if modrm is None:
            return "SUB", "??", ["Арифметика"]

        mod = (modrm & 0xC0) >> 6
        reg = (modrm & 0x38) >> 3
        rm = modrm & 0x07

        operands = f"R{reg}, R{rm}" if mod == 3 else f"R{reg}, [MEM]"
        return "SUB", operands, ["Арифметика"]

    def _parse_call(self) -> Tuple[str, str, List[str]]:
        if self.ip + 4 > len(self.data):
            return "CALL", "??", ["Переходы"]

        offset = struct.unpack('<i', self.data[self.ip:self.ip + 4])[0]
        self.ip += 4
        target = self.ip + offset
        return "CALL", f"0x{target:08X}", ["Переходы"]

    def _parse_jmp(self) -> Tuple[str, str, List[str]]:
        if self.ip + 4 > len(self.data):
            return "JMP", "??", ["Ветвление"]

        offset = struct.unpack('<i', self.data[self.ip:self.ip + 4])[0]
        self.ip += 4
        target = self.ip + offset
        return "JMP", f"0x{target:08X}", ["Ветвление"]

    def _parse_jmp_short(self) -> Tuple[str, str, List[str]]:
        if self.ip >= len(self.data):
            return "JMP", "??", ["Ветвление"]

        offset = struct.unpack('<b', self.data[self.ip:self.ip + 1])[0]
        self.ip += 1
        target = self.ip + offset
        return "JMP", f"0x{target:08X}", ["Ветвление"]

    def _parse_jcc(self) -> Tuple[str, str, List[str]]:
        opcode = self.data[self.ip - 1]
        if self.ip >= len(self.data):
            return "JCC", "??", ["Ветвление"]

        offset = struct.unpack('<b', self.data[self.ip:self.ip + 1])[0]
        self.ip += 1
        target = self.ip + offset

        jcc_types = {0x75: "JNE", 0x74: "JE"}
        return jcc_types.get(opcode, "JCC"), f"0x{target:08X}", ["Ветвление"]

    def _parse_push(self) -> Tuple[str, str, List[str]]:
        reg = self.data[self.ip - 1] - 0x50
        return "PUSH", f"R{reg}", ["Управление памятью"]

    def _parse_pop(self) -> Tuple[str, str, List[str]]:
        reg = self.data[self.ip - 1] - 0x58
        return "POP", f"R{reg}", ["Управление памятью"]

    def _parse_ret(self) -> Tuple[str, str, List[str]]:
        return "RET", "", ["Переходы"]

    def _should_display(self, categories: List[str], selected: List[str]) -> bool:
        if '7' in selected:
            return True

        mapping = {'1': 'Управление памятью', '2': 'Арифметика',
                   '3': 'Загрузка переменных', '4': 'Ветвление',
                   '5': 'Циклы', '6': 'Переходы'}

        for num in selected:
            if mapping.get(num) in categories:
                return True
        return False

    def disassemble_section(self, offset: int, size: int,
                            selected_categories: List[str],
                            max_lines: int = 0) -> Tuple[List[Instruction], int]:
        self.ip = offset
        end = offset + size
        count = 0
        displayed = 0
        instructions = []

        while self.ip < end and (max_lines == 0 or displayed < max_lines):
            start_ip = self.ip
            opcode = self._read_byte()
            if opcode is None:
                break

            if opcode not in self.opcodes:
                continue

            mnemonic, operands, categories = self.opcodes[opcode]()
            end_ip = self.ip
            machine_code = self._get_machine_code(start_ip, end_ip)

            if self._should_display(categories, selected_categories):
                instructions.append(Instruction(
                    address=f"0x{start_ip:08X}",
                    machine_code=machine_code,
                    mnemonic=mnemonic,
                    operands=operands,
                    categories=categories
                ))
                displayed += 1
            count += 1

        return instructions, count

    def find_text_section(self, sections: List[Dict]) -> Optional[Tuple[int, int]]:
        for section in sections:
            if section['name'].strip('\x00').lower() == '.text':
                return section['pointer_to_raw_data'], section['size_of_raw_data']
        return None