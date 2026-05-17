import math
from collections import Counter
from typing import Dict, List, Any


class StatisticsAnalyzer:
    def __init__(self, pe_file):
        self.pe = pe_file

    def analyze_entropy(self) -> List[Dict]:
        results = []

        for section in self.pe.sections:
            start = section['pointer_to_raw_data']
            end = start + section['size_of_raw_data']
            data = self.pe.data[start:end]

            if len(data) == 0:
                entropy = 0
            else:
                byte_counts = Counter(data)
                entropy = 0
                for count in byte_counts.values():
                    p = count / len(data)
                    entropy -= p * math.log2(p)

            results.append({
                'name': section['name'],
                'entropy': round(entropy, 3),
                'is_packed': entropy > 7.5,
                'size': len(data)
            })

        return results

    def analyze_instruction_statistics(self, instructions: List) -> Dict:
        if not instructions:
            return {}

        mnemonic_count = Counter()
        category_count = Counter()

        for instr in instructions:
            mnemonic_count[instr.mnemonic] += 1
            for cat in instr.categories:
                category_count[cat] += 1

        return {
            'total_instructions': len(instructions),
            'unique_mnemonics': len(mnemonic_count),
            'most_common': mnemonic_count.most_common(10),
            'categories': dict(category_count)
        }

    def get_summary(self) -> Dict:
        return {
            'file_size': len(self.pe.data),
            'sections_count': len(self.pe.sections),
            'is_64bit': self.pe.is_64bit,
            'entry_point': hex(self.pe.entry_point_rva),
            'entropy_analysis': self.analyze_entropy()
        }