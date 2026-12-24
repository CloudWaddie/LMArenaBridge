import io
import re
import unittest
import zipfile
from unittest.mock import patch

from src import main


def _docx(xml):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", xml)
    return raw.getvalue()


class TestAttachmentConversion(unittest.TestCase):
    def test_docx_rejects_oversized_xml_before_decompression(self):
        raw = _docx(b"x" * 4096)
        self.assertLess(len(raw), 512)
        with (
            patch.object(main, "_MAX_FILE_BYTES", 512),
            patch.object(zipfile.ZipFile, "open") as opened,
        ):
            self.assertIsNone(main._extract_docx_text(raw))
            opened.assert_not_called()

    def test_docx_bounds_actual_read_and_accepts_valid_text(self):
        raw = _docx(b"<w:p>First &amp; second</w:p><w:p>Third</w:p>")
        self.assertEqual(main._extract_docx_text(raw), "First & second\nThird")
        stream = io.BytesIO(b"x" * 512)
        with (
            patch.object(main, "_MAX_FILE_BYTES", 128),
            patch.object(zipfile.ZipFile, "open", return_value=stream),
            patch.object(stream, "read", wraps=stream.read) as read,
        ):
            self.assertIsNone(main._extract_docx_text(raw))
            read.assert_called_once_with(129)

    def test_pdf_kids_point_to_pages_and_their_content(self):
        pdf = main._text_to_simple_pdf("\n".join(f"line {i}" for i in range(111)))
        objects = dict(re.findall(rb"(\d+) 0 obj\n(.*?)\nendobj", pdf, re.S))
        kids = re.search(rb"/Kids \[(.*?)\] /Count 3", objects[b"2"])[1]
        page_ids = re.findall(rb"(\d+) 0 R", kids)
        self.assertEqual(len(page_ids), 3)
        for i, page_id in enumerate(page_ids):
            page = objects[page_id]
            self.assertIn(b"/Type /Page ", page)
            content_id = re.search(rb"/Contents (\d+) 0 R", page)[1]
            self.assertIn(f"(line {55 * i})".encode(), objects[content_id])
