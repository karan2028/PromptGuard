"""Worker process for parsing untrusted files."""
import sys
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU,(8,8))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024*1024,2*1024*1024))
except (ImportError,ValueError,OSError): pass
try:
    path=sys.argv[1]
    if path.endswith('.pdf'):
        from pypdf import PdfReader
        reader=PdfReader(path,strict=True)
        if reader.is_encrypted or len(reader.pages)>100: raise ValueError('Unsupported PDF')
        out=[]; size=0
        for page in reader.pages:
            part=page.extract_text() or ''; out.append(part);size+=len(part)
            if size>=200000: break
        text='\n'.join(out)
    else:
        from docx import Document
        doc=Document(path)
        text='\n'.join([p.text for p in doc.paragraphs]+[cell.text for table in doc.tables for row in table.rows for cell in row.cells])
    sys.stdout.buffer.write(text[:200000].encode('utf-8'))
except Exception: sys.exit(1)
