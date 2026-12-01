# -*- coding: utf-8 -*-
"""Cấu trúc dữ liệu 1 câu hỏi sau khi giải mã/trích xuất."""

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Question:
    idx: int
    qid: Optional[str] = None
    title: str = ""
    qtype: Optional[str] = None
    answers: List[str] = field(default_factory=list)
    source_url: str = ""
    decrypted_html: Optional[str] = None
    note: str = ""

    def to_dict(self):
        return {
            "idx": self.idx,
            "id": self.qid,
            "title": self.title,
            "type": self.qtype,
            "answers": self.answers,
            "source_url": self.source_url,
            "note": self.note,
        }
