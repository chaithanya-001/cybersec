"""Small, dependency-free PDF 1.4 writer for printable text-only local reports.

All user text is encoded in WinAnsi and escaped as a PDF literal. There are no
attachments, scripts, hyperlinks, external content or dynamic PDF actions.
"""
import textwrap
from io import BytesIO

def literal(text):
    return str(text).encode("cp1252",errors="replace").replace(b"\\",b"\\\\").replace(b"(",b"\\(").replace(b")",b"\\)").replace(b"\r",b" ").replace(b"\n",b" ")

class Report:
    WIDTH=595
    HEIGHT=842
    def __init__(self,title,subtitle):
        self.title=title; self.subtitle=subtitle; self.pages=[]; self.commands=[]; self.y=0
        self.page()
    def text(self,x,y,text,size=10,bold=False,color="0.10 0.19 0.26"):
        self.commands.append(f"BT /{'F2' if bold else 'F1'} {size} Tf {color} rg {x} {y} Td (".encode()+literal(text)+b") Tj ET")
    def page(self):
        if self.commands:
            self.finish_page()
        self.commands=[b"0.05 0.22 0.29 rg 0 790 595 52 re f",b"0.15 0.76 0.71 rg 0 786 595 4 re f"]
        self.text(38,807,self.title,20,True,"1 1 1")
        self.y=764
        self.paragraph(self.subtitle,size=9,color="0.32 0.40 0.47")
        self.y-=12
    def finish_page(self):
        self.commands.append(b"0.82 0.86 0.90 RG 38 43 m 557 43 l S")
        self.text(38,28,"Sentinel ZT | Local simulation report",8,False,"0.37 0.44 0.50")
        self.text(500,28,f"Page {len(self.pages)+1}",8,False,"0.37 0.44 0.50")
        self.pages.append(b"\n".join(self.commands))
        self.commands=[]
    def room(self,needed):
        if self.y-needed<58:self.page()
    def heading(self,text):
        self.room(50); self.y-=10
        self.text(38,self.y,text,14,True,"0.07 0.34 0.39");self.y-=21
    def paragraph(self,text,size=10,color="0.10 0.19 0.26",bold=False,indent=0):
        width=max(30,int((519-indent)/(size*.56)))
        for line in textwrap.wrap(str(text),width=width,replace_whitespace=True,break_long_words=True,break_on_hyphens=True) or [""]:
            self.room(size+5)
            self.text(38+indent,self.y,line,size,bold,color);self.y-=size+4
        self.y-=3
    def build(self):
        self.finish_page()
        objects=[b"<< /Type /Catalog /Pages 2 0 R >>",b"",b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
        ids=[]
        for stream in self.pages:
            pid=len(objects)+1; sid=pid+1; ids.append(pid)
            objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {sid} 0 R >>".encode())
            objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode()+stream+b"\nendstream")
        objects[1]=f"<< /Type /Pages /Count {len(ids)} /Kids [{' '.join(f'{i} 0 R' for i in ids)}] >>".encode()
        out=BytesIO();out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets=[0]
        for index,obj in enumerate(objects,1):
            offsets.append(out.tell());out.write(f"{index} 0 obj\n".encode()+obj+b"\nendobj\n")
        xref=out.tell();out.write(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
        for offset in offsets[1:]:out.write(f"{offset:010d} 00000 n \n".encode())
        out.write(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
        out.seek(0);return out
