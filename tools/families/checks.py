"""Family verification checks: for each package one import + one real call; for each CLI one real subcommand
on a tiny input. Run INSIDE a pod (offline) by tools/s2_families.py:  python3 checks.py <family> -> JSON lines.
A check passes when its code runs without exception (shell: rc 0) and prints nothing to stderr that matters.
`pip show` / `which` never count.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import traceback

W = tempfile.mkdtemp(prefix="famchk_")
os.chdir(W)

PY = {
 "plotly": "import plotly.graph_objects as go; f=go.Figure(go.Bar(x=['a'],y=[1])); h=f.to_html(include_plotlyjs=False); assert 'plotly' in h.lower()",
 "statsmodels": "import numpy as np, statsmodels.api as sm; x=np.arange(10.); y=2*x+1; r=sm.OLS(y,sm.add_constant(x)).fit(); assert abs(r.params[1]-2)<1e-6",
 "pyarrow": "import pyarrow as pa, pyarrow.parquet as pq; t=pa.table({'a':[1,2]}); pq.write_table(t,'t.parquet'); assert pq.read_table('t.parquet').num_rows==2",
 "polars": "import polars as pl; d=pl.DataFrame({'a':[1,2,3]}); assert d.select(pl.col('a').sum()).item()==6",
 "duckdb": "import duckdb; assert duckdb.sql('select 41+1').fetchone()[0]==42",
 "xlrd": "import xlrd; assert hasattr(xlrd,'open_workbook'); import xlwt if False else None" if False else "import xlrd, os; from xlrd import xldate_as_tuple; assert xldate_as_tuple(45000.5,0)[:3]==(2023,3,15)",
 "pypdf2": "from reportlab.pdfgen import canvas; c=canvas.Canvas('p2.pdf'); c.drawString(72,720,'pdf two'); c.save()\nimport PyPDF2; assert 'two' in PyPDF2.PdfReader('p2.pdf').pages[0].extract_text()",
 "click": "import click\nfrom click.testing import CliRunner\n@click.command()\n@click.option('--n', type=int)\ndef c(n):\n    click.echo(n*2)\nassert CliRunner().invoke(c,['--n','21']).output.strip()=='42'",
 "rich": "from rich.console import Console; from rich.table import Table; c=Console(record=True,width=40); t=Table('a'); t.add_row('x'); c.print(t); assert 'x' in c.export_text()",
 "tqdm": "from tqdm import tqdm; assert sum(tqdm(range(5),disable=True))==10",
 "pytz": "import pytz, datetime; d=pytz.timezone('Asia/Seoul').localize(datetime.datetime(2024,1,1)); assert d.utcoffset().total_seconds()==9*3600",
 "tomli": "import tomli; assert tomli.loads('a = 1')=={'a':1}",
 "python-dateutil": "from dateutil import parser, relativedelta; d=parser.parse('2024-01-31')+relativedelta.relativedelta(months=1); assert d.day==29",
 "markdown": "import markdown; assert '<h1>' in markdown.markdown('# T')",
 "pypdfium2": "from reportlab.pdfgen import canvas; c=canvas.Canvas('pm.pdf'); c.drawString(72,720,'pdfium'); c.save()\nimport pypdfium2 as pdfium; d=pdfium.PdfDocument('pm.pdf'); assert 'pdfium' in d[0].get_textpage().get_text_range()",
 "numpy": "import numpy as np; a=np.arange(6).reshape(2,3); assert int(a.sum())==15 and np.linalg.inv(np.eye(2)).shape==(2,2)",
 "pandas": "import pandas as pd; d=pd.DataFrame({'a':[1,2,3],'b':['x','y','x']}); assert d.groupby('b')['a'].sum()['x']==4; d.to_csv('t.csv',index=False); assert len(pd.read_csv('t.csv'))==3",
 "scipy": "from scipy import stats, optimize; r=optimize.minimize_scalar(lambda x:(x-2)**2); assert abs(r.x-2)<1e-4; assert stats.norm.cdf(0)==0.5",
 "openpyxl": "import openpyxl; wb=openpyxl.Workbook(); ws=wb.active; ws['A1']=3; ws['A2']='=A1*2'; wb.save('t.xlsx'); assert openpyxl.load_workbook('t.xlsx').active['A1'].value==3",
 "python-docx": "import docx; d=docx.Document(); d.add_heading('H',1); d.add_paragraph('hello'); d.save('t.docx'); assert docx.Document('t.docx').paragraphs[1].text=='hello'",
 "python-pptx": "from pptx import Presentation; p=Presentation(); s=p.slides.add_slide(p.slide_layouts[1]); s.shapes.title.text='T'; p.save('t.pptx'); assert Presentation('t.pptx').slides[0].shapes.title.text=='T'",
 "reportlab": "from reportlab.pdfgen import canvas; c=canvas.Canvas('r.pdf'); c.drawString(72,720,'hello pdf'); c.save(); assert open('r.pdf','rb').read(4)==b'%PDF'",
 "pypdf": "from reportlab.pdfgen import canvas; c=canvas.Canvas('p.pdf'); c.drawString(72,720,'pypdf text'); c.save()\nimport pypdf; r=pypdf.PdfReader('p.pdf'); assert 'pypdf' in r.pages[0].extract_text()",
 "pdfplumber": "from reportlab.pdfgen import canvas; c=canvas.Canvas('q.pdf'); c.drawString(72,720,'plumber text'); c.save()\nimport pdfplumber; assert 'plumber' in pdfplumber.open('q.pdf').pages[0].extract_text()",
 "matplotlib": "import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt; plt.plot([1,2],[3,4]); plt.savefig('m.png'); assert os.path.getsize('m.png')>1000",
 "pyyaml": "import yaml; assert yaml.safe_load(yaml.safe_dump({'a':[1,2]}))=={'a':[1,2]}",
 "jsonschema": "import jsonschema; jsonschema.validate({'a':1},{'type':'object','properties':{'a':{'type':'integer'}}})",
 "lxml": "from lxml import etree; t=etree.fromstring('<a><b>1</b></a>'); assert t.xpath('//b/text()')==['1']",
 "jinja2": "import jinja2; assert jinja2.Template('Hi {{n}}').render(n='x')=='Hi x'",
 "pillow": "from PIL import Image; im=Image.new('RGB',(8,8),(255,0,0)); im.save('i.png'); assert Image.open('i.png').getpixel((0,0))==(255,0,0)",
 "networkx": "import networkx as nx; g=nx.path_graph(4); assert nx.shortest_path_length(g,0,3)==3",
 "sympy": "import sympy as sp; x=sp.symbols('x'); assert sp.solve(x**2-4,x)==[-2,2]",
 "scikit-learn": "from sklearn.linear_model import LinearRegression; import numpy as np; m=LinearRegression().fit(np.array([[0],[1],[2]]),[1,3,5]); assert abs(m.coef_[0]-2)<1e-9",
 "pytest": "open('test_x.py','w').write('def test_a():\\n    assert 1+1==2\\n'); import subprocess,sys; r=subprocess.run([sys.executable,'-m','pytest','-q','test_x.py'],capture_output=True,text=True); assert r.returncode==0, r.stdout",
 "pymupdf": "import pymupdf; d=pymupdf.open(); p=d.new_page(); p.insert_text((72,72),'mupdf text'); d.save('f.pdf'); assert 'mupdf' in pymupdf.open('f.pdf')[0].get_text()",
 "pydantic": "from pydantic import BaseModel\nclass M(BaseModel):\n    a: int\nassert M(a='3').a==3",
 "seaborn": "import matplotlib; matplotlib.use('Agg'); import seaborn as sns, pandas as pd; ax=sns.barplot(data=pd.DataFrame({'x':['a','b'],'y':[1,2]}),x='x',y='y'); ax.figure.savefig('s.png'); assert os.path.getsize('s.png')>1000",
 "beautifulsoup4": "from bs4 import BeautifulSoup; assert BeautifulSoup('<p class=c>hi</p>','html.parser').find('p',class_='c').text=='hi'",
 "xlsxwriter": "import xlsxwriter; wb=xlsxwriter.Workbook('w.xlsx'); ws=wb.add_worksheet(); ws.write_formula('A1','=1+1'); wb.close(); assert os.path.getsize('w.xlsx')>1000",
 "requests": "import requests; r=requests.Request('GET','http://example.invalid/x',params={'a':1}).prepare(); assert r.url.endswith('x?a=1')",
 "tabulate": "from tabulate import tabulate; assert 'a' in tabulate([[1,2]],headers=['a','b'])",
 "uv": "import subprocess; r=subprocess.run(['uv','--offline','pip','compile','-','--no-header'],input='',capture_output=True,text=True); assert r.returncode==0, r.stderr",
 "pdf2image": "from reportlab.pdfgen import canvas; c=canvas.Canvas('g.pdf'); c.drawString(72,720,'img'); c.save()\nfrom pdf2image import convert_from_path; ims=convert_from_path('g.pdf',dpi=30); assert len(ims)==1",
 "pytesseract": "from PIL import Image, ImageDraw, ImageFont; im=Image.new('L',(400,80),255); d=ImageDraw.Draw(im); f=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',40); d.text((10,15),'HELLO 42',fill=0,font=f); im.save('o.png')\nimport pytesseract; t=pytesseract.image_to_string(Image.open('o.png')); assert 'HELLO' in t.upper(), t",
 "markitdown": "import docx; d=docx.Document(); d.add_heading('Title X',1); d.save('mk.docx')\nfrom markitdown import MarkItDown; r=MarkItDown().convert('mk.docx'); assert 'Title X' in r.text_content",
 "weasyprint": "from weasyprint import HTML; HTML(string='<h1>w</h1>').write_pdf('wp.pdf'); assert open('wp.pdf','rb').read(4)==b'%PDF'",
 "opencv-python-headless": "import cv2, numpy as np; im=np.zeros((20,20,3),np.uint8); g=cv2.cvtColor(im,cv2.COLOR_BGR2GRAY); assert cv2.imwrite('c.png',g) and cv2.imread('c.png').shape[:2]==(20,20)",
 "imageio": "import imageio.v3 as iio, numpy as np; iio.imwrite('x.png',np.zeros((4,4,3),np.uint8)); assert iio.imread('x.png').shape==(4,4,3)",
 "imageio-ffmpeg": "import imageio_ffmpeg, subprocess; exe=imageio_ffmpeg.get_ffmpeg_exe(); r=subprocess.run([exe,'-hide_banner','-f','lavfi','-i','sine=d=0.2','-y','s.wav'],capture_output=True); assert r.returncode==0",
 "pydub": "from pydub.generators import Sine; s=Sine(440).to_audio_segment(duration=200); s.export('p.mp3',format='mp3'); from pydub import AudioSegment; assert abs(len(AudioSegment.from_file('p.mp3'))-200)<60",
 "soundfile": "import soundfile as sf, numpy as np; sf.write('a.wav',np.zeros(800),8000); d,sr=sf.read('a.wav'); assert sr==8000 and len(d)==800",
 "moviepy": "from moviepy import ColorClip; ColorClip((32,32),(255,0,0),duration=0.5).write_videofile('v.mp4',fps=10,logger=None); assert os.path.getsize('v.mp4')>100",
 "scikit-image": "from skimage import filters, data; import numpy as np; e=filters.sobel(np.eye(8)); assert e.shape==(8,8)",
}

CLI = {
 "git": "git init -q r && cd r && git -c user.email=a@b -c user.name=a commit -q --allow-empty -m init && git log --oneline | grep -q init",
 "jq": "echo '{\"a\":[1,2,3]}' | jq '.a|add' | grep -qx 6",
 "sqlite3": "sqlite3 t.db 'create table t(x); insert into t values(4),(5);' && [ \"$(sqlite3 t.db 'select sum(x) from t')\" = 9 ]",
 "unzip": "echo hi > z.txt && zip -q z.zip z.txt && rm z.txt && unzip -q z.zip && grep -q hi z.txt",
 "zip": "echo hi > y.txt && zip -q y.zip y.txt && [ -s y.zip ]",
 "file": "echo '%PDF-1.4' > f.pdf && file f.pdf | grep -qi pdf",
 "procps": "ps -o pid= -p $$ | grep -q $$",
 "bc": "[ \"$(echo '2^10' | bc)\" = 1024 ]",
 "ripgrep": "printf 'alpha\\nbeta\\n' > rg.txt && rg -n beta rg.txt | grep -q '2:beta'",
 "tree": "mkdir -p td/a && tree td | grep -q a",
 "make": "printf 'all:\\n\\techo made > m.out\\n' > Makefile && make -s && grep -q made m.out",
 "xxd": "printf 'AB' | xxd -p | grep -qx 4142",
 "less": "echo hi | less -F | grep -q hi",
 "patch": "printf 'a\\n' > p1 && printf 'b\\n' > p2 && (diff -u p1 p2 > d.patch || true) && patch -s p1 d.patch && grep -qx b p1",
 "curl": "curl -s file:///etc/hostname >/dev/null",
 "ca-certificates": "test -s /etc/ssl/certs/ca-certificates.crt",
 "pandoc": "printf '# Title\\n\\ntext\\n' > d.md && pandoc d.md -o d.html && grep -q '<h1' d.html && pandoc d.md -o d.docx && [ -s d.docx ]",
 "poppler-utils": "python3 -c \"from reportlab.pdfgen import canvas; c=canvas.Canvas('pp.pdf'); c.drawString(72,720,'poppler ok'); c.save()\" && pdftotext pp.pdf - | grep -q 'poppler ok' && pdfinfo pp.pdf | grep -q Pages && pdftoppm -r 20 -png pp.pdf pg && ls pg*.png",
 "ghostscript": "python3 -c \"from reportlab.pdfgen import canvas; c=canvas.Canvas('gs.pdf'); c.drawString(72,720,'gs'); c.save()\" && gs -q -dBATCH -dNOPAUSE -sDEVICE=png16m -r20 -sOutputFile=gs.png gs.pdf && [ -s gs.png ]",
 "qpdf": "python3 -c \"from reportlab.pdfgen import canvas; c=canvas.Canvas('qp.pdf'); c.drawString(72,720,'q'); c.showPage(); c.drawString(72,720,'r'); c.save()\" && qpdf --check qp.pdf >/dev/null && qpdf qp.pdf --pages . 1 -- one.pdf && [ \"$(qpdf --show-npages one.pdf)\" = 1 ]",
 "tesseract-ocr": "python3 -c \"from PIL import Image,ImageDraw,ImageFont; im=Image.new('L',(300,60),255); ImageDraw.Draw(im).text((5,5),'OCR 7',fill=0,font=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',36)); im.save('t.png')\" && tesseract t.png - 2>/dev/null | grep -qi ocr",
 "tesseract-ocr-eng": "tesseract --list-langs 2>&1 | grep -qx eng",
 "libreoffice-writer-nogui": "printf 'hello odt\\n' > lo.txt && timeout 120 soffice --headless --convert-to docx lo.txt >/dev/null 2>&1 && [ -s lo.docx ]",
 "libreoffice-calc-nogui": "printf 'a,b\\n1,=A2*3\\n' > lc.csv && timeout 120 soffice --headless --convert-to xlsx lc.csv >/dev/null 2>&1 && python3 -c \"import openpyxl; assert openpyxl.load_workbook('lc.xlsx').active['A2'].value==1\"",
 "libreoffice-impress-nogui": "python3 -c \"from pptx import Presentation; p=Presentation(); p.slides.add_slide(p.slide_layouts[0]).shapes.title.text='X'; p.save('li.pptx')\" && timeout 120 soffice --headless --convert-to pdf li.pptx >/dev/null 2>&1 && [ -s li.pdf ]",
 "fonts-dejavu-core": "test -f /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
 "libpango-1.0-0": "ls /usr/lib/x86_64-linux-gnu/libpango-1.0.so.0",
 "libpangoft2-1.0-0": "ls /usr/lib/x86_64-linux-gnu/libpangoft2-1.0.so.0",
 "ffmpeg": "ffmpeg -hide_banner -loglevel error -f lavfi -i testsrc=d=0.5:s=32x32 -f lavfi -i sine=d=0.5 -shortest -y t.mp4 && ffprobe -v error -show_entries format=duration -of csv=p=0 t.mp4 | grep -q '0\\.'",
 "imagemagick": "convert -size 16x16 xc:red im.png && identify -format '%w' im.png | grep -qx 16",
 "sox": "sox -n -r 8000 s.wav synth 0.2 sine 440 && soxi -D s.wav | grep -q '0.2'",
 "libimage-exiftool-perl": "python3 -c \"from PIL import Image; Image.new('RGB',(4,4)).save('e.jpg')\" && exiftool -Artist=Tester -overwrite_original e.jpg >/dev/null && exiftool -s3 -Artist e.jpg | grep -qx Tester",
 "webp": "python3 -c \"from PIL import Image; Image.new('RGB',(8,8)).save('w.png')\" && cwebp -quiet w.png -o w.webp && dwebp -quiet w.webp -o w2.png && [ -s w2.png ]",
 "libsndfile1": "ls /usr/lib/x86_64-linux-gnu/libsndfile.so.1",
 "xz-utils": "echo xz > x.txt && xz -k x.txt && xz -dc x.txt.xz | grep -qx xz",
 "python3-venv": "python3 -m venv vv && vv/bin/python -c 'import sys; print(sys.prefix)' | grep -q vv",
 "python3-pip": "python3 -m pip list --format=json | python3 -c 'import json,sys; assert any(p[\"name\"]==\"pip\" for p in json.load(sys.stdin))'",
 "node": "node -e \"const fs=require('fs'); fs.writeFileSync('n.json', JSON.stringify({a:[1,2]})); if (JSON.parse(fs.readFileSync('n.json')).a.length!==2) process.exit(1)\"",
 "npm": "mkdir -p np && cd np && npm init -y >/dev/null && npm pkg get name | grep -q np",
 "typescript": "printf 'const x: number = 41 + 1; console.log(x);\\n' > a.ts && tsc --outDir tsout a.ts && node tsout/a.js | grep -qx 42",
 "tsx": "printf 'const y: string = \"ok\"; console.log(y);\\n' > b.ts && tsx b.ts | grep -qx ok",
}


def run_py(name, code):
    t = time.time()
    try:
        exec(compile(code, name, "exec"), {"os": os, "__name__": "__chk__"})
        return {"name": name, "kind": "py", "ok": True, "sec": round(time.time() - t, 2)}
    except BaseException as e:  # noqa: BLE001
        return {"name": name, "kind": "py", "ok": False, "sec": round(time.time() - t, 2),
                "err": (traceback.format_exc()[-800:])}


def run_cli(name, cmd):
    t = time.time()
    r = subprocess.run(["bash", "-c", "set -o pipefail; " + cmd], capture_output=True, text=True,
                       timeout=300)
    out = {"name": name, "kind": "cli", "ok": r.returncode == 0, "sec": round(time.time() - t, 2)}
    if r.returncode:
        out["err"] = (r.stdout[-400:] + "\n" + r.stderr[-600:]).strip()
    return out


if __name__ == "__main__":
    fam = json.loads(open(sys.argv[1]).read())  # {"pip": [...], "apt": [...], "npm_global": [...]}
    for p in fam.get("pip", []):
        p = p.split("[")[0]
        print(json.dumps(run_py(p, PY[p]) if p in PY else {"name": p, "kind": "py", "ok": False, "err": "no check"}),
              flush=True)
    for a in fam.get("apt", []) + fam.get("npm_global", []) + fam.get("extra_cli", []):
        print(json.dumps(run_cli(a, CLI[a]) if a in CLI else {"name": a, "kind": "cli", "ok": False,
                                                               "err": "no check"}), flush=True)
