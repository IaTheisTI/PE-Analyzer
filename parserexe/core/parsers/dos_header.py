import struct
from typing import Tuple
from parserexe.core.exceptions import InvalidPEFile


class DosHeaderParser:
    DOS_SIGNATURE = b'MZ'

    def __init__(self, data: bytes):
        self.data = data
        self.pe_offset = 0

    def parse(self) -> int:
        if len(self.data) < 2:
            raise InvalidPEFile("Файл слишком маленький")

        magic = self.data[0:2]
        if magic != self.DOS_SIGNATURE:
            raise InvalidPEFile(f"Не найден DOS заголовок (MZ). Найдено: {magic}")

        if len(self.data) < 0x40:
            raise InvalidPEFile("Файл слишком маленький для DOS заголовка")

        self.pe_offset = struct.unpack_from("<I", self.data, 0x3C)[0]
        return self.pe_offset

    def get_dos_stub(self) -> bytes:
        if not self.pe_offset:
            self.parse()
        return self.data[0x40:self.pe_offset]

    def is_valid(self) -> bool:
        try:
            self.parse()
            return True
        except InvalidPEFile:
            return False