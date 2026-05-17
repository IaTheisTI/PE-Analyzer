from typing import List, Dict, Optional
from parserexe.core.exceptions import RVANotFoundError


class RvaConverter:

    def __init__(self, sections: List[Dict]):
        self.sections = sections

    def rva_to_offset(self, rva: int) -> Optional[int]:
        for section in self.sections:
            start = section['virtual_address']
            end = start + section.get('size_of_raw_data', 0)

            if start <= rva < end:
                return section['pointer_to_raw_data'] + (rva - start)

        return None

    def rva_to_offset_raise(self, rva: int) -> int:
        offset = self.rva_to_offset(rva)
        if offset is None:
            raise RVANotFoundError(f"RVA {hex(rva)} не найден ни в одной секции")
        return offset

    def offset_to_rva(self, offset: int) -> Optional[int]:
        for section in self.sections:
            start_offset = section['pointer_to_raw_data']
            end_offset = start_offset + section.get('size_of_raw_data', 0)

            if start_offset <= offset < end_offset:
                return section['virtual_address'] + (offset - start_offset)

        return None