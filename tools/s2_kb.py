"""S2 knowledge tables: import->PyPI names, CLI classes, brew->apt, online/unsupported markers.

Hand-curated from the demand counts over the pool (data/s2_cache/extract_pool.jsonl, S1 runtime fields).
"""
from __future__ import annotations

import re
from pathlib import Path

from tools.s2_extract import NODE_BUILTINS as NODE_BUILTINS_SET  # noqa: E402

# ------------------------------------------------------------------ python import -> PyPI distribution

IMPORT_OVERRIDES = {
    "cv2": "opencv-python-headless", "yaml": "pyyaml", "docx": "python-docx", "pptx": "python-pptx",
    "PIL": "pillow", "sklearn": "scikit-learn", "skimage": "scikit-image", "fitz": "pymupdf",
    "pymupdf": "pymupdf", "bs4": "beautifulsoup4", "dateutil": "python-dateutil", "dotenv": "python-dotenv",
    "jwt": "pyjwt", "magic": "python-magic", "git": "gitpython", "Crypto": "pycryptodome",
    "OpenSSL": "pyopenssl", "Levenshtein": "levenshtein", "frontmatter": "python-frontmatter",
    "slugify": "python-slugify", "serial": "pyserial", "usb": "pyusb", "zmq": "pyzmq", "Bio": "biopython",
    "attr": "attrs", "pdfminer": "pdfminer.six", "PyPDF2": "pypdf2", "fontTools": "fonttools",
    "mpl_toolkits": "matplotlib", "pylab": "matplotlib", "google.protobuf": "protobuf", "ruamel": "ruamel.yaml",
    "docx2pdf": "docx2pdf", "telegram": "python-telegram-bot", "discord": "discord.py",
    "markdown": "markdown", "pygments": "pygments", "jinja2": "jinja2", "Image": "pillow",
    "pkg_resources": "setuptools", "sentence_transformers": "sentence-transformers",
    "faster_whisper": "faster-whisper", "shapefile": "pyshp", "osgeo": "gdal", "netCDF4": "netcdf4",
    "tables": "tables", "imageio_ffmpeg": "imageio-ffmpeg", "pillow_heif": "pillow-heif",
    "swisseph": "pyswisseph", "pydicom": "pydicom", "ffmpeg": "ffmpeg-python", "midiutil": "midiutil",
    "MIDIUtil": "midiutil", "pptx_ea": "python-pptx", "numpy_financial": "numpy-financial",
    "pandas_ta": "pandas-ta", "dash_bootstrap_components": "dash-bootstrap-components",
    "dash_ag_grid": "dash-ag-grid", "pydantic_settings": "pydantic-settings", "pydantic_core": "pydantic-core",
    "typing_extensions": "typing-extensions", "rest_framework": "djangorestframework",
    "django_filters": "django-filter", "langchain_core": "langchain-core", "langchain_openai": "langchain-openai",
    "langchain_community": "langchain-community", "langchain_text_splitters": "langchain-text-splitters",
    "google.genai": "google-genai", "googleapiclient": "google-api-python-client",
    "prometheus_client": "prometheus-client", "confluent_kafka": "confluent-kafka", "kafka": "kafka-python",
    "tree_sitter": "tree-sitter", "tree_sitter_languages": "tree-sitter-languages", "uuid_utils": "uuid-utils",
    "qdrant_client": "qdrant-client", "sentry_sdk": "sentry-sdk", "psycopg2": "psycopg2-binary",
    "psycopg": "psycopg", "MySQLdb": "mysqlclient", "mysql": "mysql-connector-python", "pymysql": "pymysql",
    "win32api": None, "win32com": None, "winreg": None, "_winapi": None, "AppKit": None, "Foundation": None,
    "objc": None, "Quartz": None, "gi": None, "dbus": None, "uno": None, "unohelper": None, "com": None,
    "bpy": None, "bmesh": None, "mathutils": None, "bpy_extras": None, "addon_utils": None, "bge": None,
    "FreeCAD": None, "Part": None, "Mesh": None, "FreeCADGui": None, "substance_painter": None,
    "maya": None, "pymel": None, "hou": None, "nuke": None, "unreal": None, "c4d": None, "rhinoscriptsyntax": None,
    "Rhino": None, "pcbnew": None, "kicad_core": None, "arcpy": None, "qgis": None, "sd": None,
    "cudf": None, "cuopt": None, "cupy": None, "pycuda": None, "tensorrt": None,
    "ocp": None, "OCP": "cadquery-ocp", "cadquery": "cadquery", "build123d": "build123d",
    "dateparser": "dateparser", "lunar_python": "lunar-python", "zhdate": "zhdate",
    "pymupdf4llm": "pymupdf4llm", "markitdown": "markitdown", "pdf2image": "pdf2image",
    "pypdfium2": "pypdfium2", "pytesseract": "pytesseract", "pyzbar": "pyzbar", "qrcode": "qrcode",
    "barcode": "python-barcode", "xlsxwriter": "xlsxwriter", "xlrd": "xlrd", "xlwt": "xlwt",
    "odf": "odfpy", "ebooklib": "ebooklib", "mammoth": "mammoth", "docxtpl": "docxtpl",
    "docxcompose": "docxcompose", "weasyprint": "weasyprint", "cairosvg": "cairosvg", "svglib": "svglib",
    "fpdf": "fpdf2", "pikepdf": "pikepdf", "camelot": "camelot-py", "tabula": "tabula-py",
    "bidi": "python-bidi", "arabic_reshaper": "arabic-reshaper", "icalendar": "icalendar", "vobject": "vobject",
    "chess": "chess", "music21": "music21", "mido": "mido", "pretty_midi": "pretty-midi",
    "midi2audio": "midi2audio", "soundfile": "soundfile", "librosa": "librosa", "pydub": "pydub",
    "av": "av", "moviepy": "moviepy", "imageio": "imageio", "rawpy": "rawpy", "rembg": "rembg",
    "trimesh": "trimesh", "ezdxf": "ezdxf", "shapely": "shapely", "pyproj": "pyproj", "geopandas": "geopandas",
    "rasterio": "rasterio", "fiona": "fiona", "folium": "folium", "geopy": "geopy", "h3": "h3",
    "nibabel": "nibabel", "scanpy": "scanpy", "anndata": "anndata", "mudata": "mudata", "pysam": "pysam",
    "rdkit": "rdkit", "pubchempy": "pubchempy", "pyopenms": "pyopenms", "pint": "pint",
    "uncertainties": "uncertainties", "sympy": "sympy", "statsmodels": "statsmodels", "lifelines": "lifelines",
    "sksurv": "scikit-survival", "neurokit2": "neurokit2", "simpy": "simpy", "pymoo": "pymoo",
    "networkx": "networkx", "igraph": "igraph", "graphviz": "graphviz", "pydot": "pydot",
    "plotly": "plotly", "seaborn": "seaborn", "bokeh": "bokeh", "altair": "altair", "wordcloud": "wordcloud",
    "mplfinance": "mplfinance", "xmltodict": "xmltodict", "defusedxml": "defusedxml", "toml": "toml",
    "tomli": "tomli", "tomlkit": "tomlkit", "jsonschema": "jsonschema", "jcs": "jcs", "olefile": "olefile",
    "magika": "magika", "textblob": "textblob", "nltk": "nltk", "jieba": "jieba", "rapidfuzz": "rapidfuzz",
    "regex": "regex", "chardet": "chardet", "unidecode": "unidecode", "rich": "rich", "click": "click",
    "typer": "typer", "tqdm": "tqdm", "loguru": "loguru", "structlog": "structlog", "psutil": "psutil",
    "platformdirs": "platformdirs", "aiofiles": "aiofiles", "pyarrow": "pyarrow", "polars": "polars",
    "duckdb": "duckdb", "xarray": "xarray", "h5py": "h5py", "zarr": "zarr", "dask": "dask",
    "lxml": "lxml", "openpyxl": "openpyxl", "reportlab": "reportlab", "pypdf": "pypdf",
    "pdfplumber": "pdfplumber", "matplotlib": "matplotlib", "numpy": "numpy", "pandas": "pandas",
    "scipy": "scipy", "pytest": "pytest", "pydantic": "pydantic", "fastapi": "fastapi", "uvicorn": "uvicorn",
    "starlette": "starlette", "sqlalchemy": "sqlalchemy", "sqlmodel": "sqlmodel", "alembic": "alembic",
    "flask": "flask", "django": "django", "httpx": "httpx", "requests": "requests", "aiohttp": "aiohttp",
    "cryptography": "cryptography", "manim": "manim", "textual": "textual", "marimo": "marimo",
    "pypandoc": "pypandoc", "bm25s": "bm25s", "diagrams": "diagrams", "svgutils": "svgutils",
    "lottie": "lottie", "pyvista": "pyvista", "skgstat": "scikit-gstat", "openpiv": "openpiv",
    "shap": "shap", "xgboost": "xgboost", "lightgbm": "lightgbm", "catboost": "catboost",
    "joblib": "joblib", "mlflow": "mlflow", "optuna": "optuna", "pymc": "pymc", "arviz": "arviz",
    "prophet": "prophet", "hypothesis": "hypothesis", "faker": "faker", "babel": "babel", "pytz": "pytz",
    "tzdata": "tzdata", "arrow": "arrow", "pendulum": "pendulum", "holidays": "holidays",
    "backtrader": "backtrader", "vectorbt": "vectorbt", "ta": "ta", "talib": "ta-lib", "empyrical": "empyrical",
    "quantstats": "quantstats", "astropy": "astropy", "skyfield": "skyfield", "ephem": "ephem",
    "pysolar": "pysolar", "chromadb": "chromadb", "tiktoken": "tiktoken", "marshmallow": "marshmallow",
    "attrs": "attrs", "cattrs": "cattrs", "msgspec": "msgspec", "orjson": "orjson", "ujson": "ujson",
    "simplejson": "simplejson", "msgpack": "msgpack", "yaml_include": "pyyaml-include", "pyparsing": "pyparsing",
    "sqlparse": "sqlparse", "sqlglot": "sqlglot", "mistune": "mistune", "markdown_it": "markdown-it-py",
    "html2text": "html2text", "markdownify": "markdownify", "bleach": "bleach", "nbformat": "nbformat",
    "nbconvert": "nbconvert", "pptx2pdf": None, "comtypes": None, "pythoncom": None, "pywintypes": None,
    "angr": "angr", "claripy": "claripy", "capstone": "capstone", "keystone": "keystone-engine",
    "pwn": "pwntools", "unicorn": "unicorn", "pefile": "pefile", "yara": "yara-python", "scapy": "scapy",
    "tomllib_w": None, "torch": "torch", "torchvision": "torchvision", "tensorflow": "tensorflow",
    "keras": "keras", "jax": "jax", "transformers": "transformers", "datasets": "datasets",
    "stable_baselines3": "stable-baselines3", "gymnasium": "gymnasium", "gym": "gym",
    "paddleocr": "paddleocr", "easyocr": "easyocr", "ultralytics": "ultralytics", "onnxruntime": "onnxruntime",
    "moderngl": "moderngl", "pygame": "pygame", "pyglet": "pyglet", "kivy": "kivy", "tkinter": None,
    "PyQt5": "pyqt5", "PyQt6": "pyqt6", "PySide6": "pyside6", "wx": "wxpython",
    "yfinance": "yfinance", "akshare": "akshare", "tushare": "tushare", "ccxt": "ccxt",
    "openai": "openai", "anthropic": "anthropic", "boto3": "boto3", "botocore": "botocore",
    "google": None,  # ambiguous namespace (protobuf / google-cloud-* / google-genai)
    "ollama": "ollama", "langchain": "langchain", "langgraph": "langgraph", "llama_index": "llama-index",
    "streamlit": "streamlit", "gradio": "gradio", "dash": "dash", "panel": "panel", "reflex": "reflex",
    "redis": "redis", "pymongo": "pymongo", "elasticsearch": "elasticsearch", "celery": "celery",
    "temporalio": "temporalio", "kasa": "python-kasa", "garminconnect": "garminconnect",
    "mcp": "mcp", "fastmcp": "fastmcp", "ladybug": "ladybug-core", "allotropy": "allotropy",
    "scvi": "scvi-tools", "scvelo": "scvelo", "omicverse": "omicverse", "tooluniverse": "tooluniverse",
    "vizro": "vizro", "letterboxdpy": "letterboxdpy", "easyofd": "easyofd", "mootdx": "mootdx", "tdxpy": "tdxpy",
    "chdb": "chdb", "pysheds": "pysheds", "music_tag": "music-tag", "mutagen": "mutagen", "eyed3": "eyed3",
    "exifread": "exifread", "piexif": "piexif", "pyexiv2": "pyexiv2", "colorama": "colorama",
    "termcolor": "termcolor", "tabulate": "tabulate", "prettytable": "prettytable", "humanize": "humanize",
    "inflect": "inflect", "num2words": "num2words", "pycountry": "pycountry", "phonenumbers": "phonenumbers",
    "email_validator": "email-validator", "validators": "validators", "jsonpath_ng": "jsonpath-ng",
    "jmespath": "jmespath", "deepdiff": "deepdiff", "dictdiffer": "dictdiffer", "pandera": "pandera",
    "great_expectations": "great-expectations", "openpyxl_image_loader": None,
}

# ------------------------------------------------------------------ CLI classes
# base: present in every family image (coreutils, python3, pip, bash ...) -> never a dependency.
BASE_CLI = set("""bash sh cat grep egrep fgrep sed awk head tail cp mv rm mkdir ls find sort uniq wc tr cut date
basename dirname mktemp touch chmod chown ln tee diff cmp xargs sleep pwd stat du df tar gzip gunzip zcat env echo
printf test seq comm paste which kill uname id sha256sum sha1sum md5sum base64 od true false yes nl fold expand tac
rev split join realpath readlink timeout nohup numfmt shuf truncate mkfifo rmdir hostname whoami sync python python3
pip pip3 dd fmt csplit tsort install expr factor cksum b2sum sum logname nproc printenv getopt tput clear iconv
locale mawk gawk perl sha224sum sha384sum sha512sum zgrep zless zdiff zmore who w uptime findmnt script
pstats cProfile lsblk mount umount more watch flock setsid nice renice ionice getent groups users last lscpu
dmesg ldd jobs fg bg ulimit prove Grep Read Glob glob Bash""".split())

# family-provided CLIs (installed by tools/families/*.sh) -> family name that provides it
FAMILY_CLI = {
    # py-data
    "git": "py-data", "jq": "py-data", "sqlite3": "py-data", "unzip": "py-data", "zip": "py-data",
    "file": "py-data", "ps": "py-data", "free": "py-data", "top": "py-data", "pgrep": "py-data", "bc": "py-data",
    "rg": "py-data", "tree": "py-data", "make": "py-data", "xxd": "py-data", "less": "py-data",
    "patch": "py-data", "pytest": "py-data", "uv": "py-data", "curl": "py-data", "wget": "py-data",
    "gpg": None,
    # docs
    "pandoc": "docs", "pdftoppm": "docs", "pdftotext": "docs", "pdfinfo": "docs", "pdfimages": "docs",
    "pdfseparate": "docs", "pdfunite": "docs", "pdftohtml": "docs", "pdffonts": "docs", "pdftocairo": "docs",
    "gs": "docs", "ghostscript": "docs", "qpdf": "docs", "soffice": "docs", "libreoffice": "docs",
    "lowriter": "docs", "localc": "docs", "tesseract": "docs",
    # media
    "ffmpeg": "media", "ffprobe": "media", "ffplay": None, "magick": "media", "convert": "media",
    "identify": "media", "mogrify": "media", "montage": "media", "composite": "media", "sox": "media",
    "soxi": "media", "exiftool": "media", "cwebp": "media", "dwebp": "media", "gif2webp": "media",
    # node
    "node": "node", "npm": "node", "npx": "node", "nodejs": "node", "tsc": "node", "tsx": "node",
    "pnpm": "node", "yarn": "node", "corepack": "node", "uvx": "py-data", "pnpx": "node",
    "pkill": "py-data", "pmap": "py-data", "pgrep": "py-data", "vmstat": "py-data", "watch": "py-data",
}
# Debian/brew-ish names that a family already covers -> family
APT_ALIAS_FAMILY = {"libreoffice": "docs", "libreoffice-core": "docs", "libreoffice-writer": "docs",
                    "libreoffice-calc": "docs", "libreoffice-impress": "docs", "soffice": "docs", "weasyprint": "docs",
                    "tesseract": "docs", "poppler": "docs", "ghostscript": "docs", "pandoc": "docs",
                    "imagemagick": "media", "ffmpeg": "media", "exiftool": "media", "sox": "media", "webp": "media",
                    "libimage-exiftool-perl": "media", "nodejs": "node", "npm": "node", "ripgrep": "py-data",
                    "sqlite3": "py-data", "sqlite": "py-data", "jq": "py-data", "git": "py-data", "bc": "py-data",
                    "xxd": "py-data", "curl": "py-data", "tree": "py-data", "make": "py-data", "zip": "py-data",
                    "unzip": "py-data", "file": "py-data", "procps": "py-data"}

# CLIs installable from Debian bookworm apt (not in any family) -> apt package
APT_CLI = {
    "dot": "graphviz", "neato": "graphviz", "inkscape": None, "rsvg-convert": "librsvg2-bin",
    "optipng": "optipng", "pngquant": "pngquant", "jpegoptim": "jpegoptim", "gifsicle": "gifsicle",
    "zbarimg": "zbar-tools", "qrencode": "qrencode", "mutool": "mupdf-tools", "pdftk": "pdftk-java",
    "wkhtmltopdf": "wkhtmltopdf", "xmllint": "libxml2-utils", "xsltproc": "xsltproc", "csvtool": "csvtool",
    "yq": None, "shellcheck": "shellcheck", "shfmt": "shfmt", "hyperfine": "hyperfine", "fd": "fd-find",
    "fdfind": "fd-find", "bat": "bat", "batcat": "bat", "fzf": "fzf", "htop": "htop", "lsof": "lsof",
    "strace": None, "gdb": "gdb", "valgrind": "valgrind", "gcc": "gcc", "g++": "g++", "cc": "gcc",
    "clang": "clang", "clang++": "clang", "cmake": "cmake", "ninja": "ninja-build", "lua": "lua5.4",
    "Rscript": "r-base-core", "R": "r-base-core", "php": "php-cli", "ruby": "ruby", "perl": "perl",
    "ctags": "universal-ctags", "cloc": "cloc", "dos2unix": "dos2unix", "unrar": None, "7z": "p7zip-full",
    "xz": "xz-utils", "bzip2": "bzip2", "zstd": "zstd", "rsync": "rsync", "parallel": "parallel",
    "lilypond": "lilypond", "fluidsynth": "fluidsynth", "timidity": "timidity", "abc2midi": "abcmidi",
    "espeak": "espeak-ng", "espeak-ng": "espeak-ng", "potrace": "potrace", "openscad": "openscad",
    "gnuplot": "gnuplot-nox", "aspell": "aspell", "hunspell": "hunspell", "pdflatex": "texlive-latex-base",
    "xelatex": "texlive-xetex", "latexmk": "latexmk", "lualatex": "texlive-luatex", "bibtex": "texlive-binaries",
    "plantuml": None, "mmdc": None, "sqlfluff": None, "duckdb": None, "csvkit": None, "mlr": "miller",
    "xmlstarlet": "xmlstarlet", "html2text": "html2text", "lynx": None, "w3m": None, "tidy": "tidy",
    "img2pdf": "img2pdf", "ocrmypdf": "ocrmypdf", "djvused": "djvulibre-bin", "ebook-convert": "calibre",
    "mediainfo": "mediainfo", "mkvmerge": "mkvtoolnix", "flac": "flac", "lame": "lame", "opusenc": "opus-tools",
    "pngcrush": "pngcrush", "jpegtran": "libjpeg-turbo-progs", "heif-convert": "libheif-examples",
    "vips": "libvips-tools", "gm": "graphicsmagick", "ack": "ack", "entr": None, "watchman": None,
    "sqlcipher": "sqlcipher", "redis-server": "redis-server", "pg_ctl": None, "nginx": None,
    "openssl": "openssl", "ssh-keygen": "openssh-client", "nmap": None, "tshark": None, "tcpdump": None,
    "binwalk": "binwalk", "strings": "binutils", "objdump": "binutils", "readelf": "binutils", "nm": "binutils",
    "hexdump": "bsdextrautils", "column": "bsdextrautils", "jo": "jo", "gron": "gron", "pv": "pv",
    "bsdtar": "libarchive-tools", "cabextract": "cabextract", "unar": "unar", "wasm-tools": None,
}

# CLIs installable as pinned PyPI / npm packages (per-skill extra)
PIP_CLI = {**{c: "rez" for c in "rez rez-env rez-search rez-context rez-build rez-config rez-test rez-release "
                                 "rez-pip rez-memcache rez-pkg-cache rez-benchmark rez-depends rez-bind".split()},
           "safety": "safety", "pycln": "pycln", "lit": "lit", "duckdb": "duckdb-cli", "ty": "ty", "prefect": "prefect", "overcast-to-sqlite": "overcast-to-sqlite",
           "sqlite-utils": "sqlite-utils", "csvs-to-sqlite": "csvs-to-sqlite", "jsonschema": "jsonschema",
           "pygmentize": "pygments", "rst2pdf": "rst2pdf", "nbstripout": "nbstripout", "djlint": "djlint",
           "sqlglot": "sqlglot", "pyreverse": "pylint", "ruff": "ruff", "black": "black", "mypy": "mypy", "isort": "isort", "flake8": "flake8",
           "pylint": "pylint", "yamllint": "yamllint", "sqlfluff": "sqlfluff", "csvlook": "csvkit",
           "csvcut": "csvkit", "csvstat": "csvkit", "in2csv": "csvkit", "csvsql": "csvkit",
           "markitdown": "markitdown", "pre-commit": "pre-commit", "yq": "yq", "httpie": None,
           "duckdb": "duckdb", "dbt": "dbt-duckdb", "manim": "manim", "jupyter": "jupyter", "nbconvert": "nbconvert",
           "datasette": "datasette", "sqlite-utils": "sqlite-utils", "cookiecutter": "cookiecutter",
           "bandit": "bandit", "semgrep": "semgrep", "vulture": "vulture", "radon": "radon", "pyright": "pyright",
           "coverage": "coverage", "tox": "tox", "nox": "nox", "pdm": None, "poetry": "poetry",
           "hatch": "hatch", "twine": "twine", "uvicorn": "uvicorn", "gunicorn": "gunicorn", "mkdocs": "mkdocs",
           "sphinx-build": "sphinx", "ocrmypdf": "ocrmypdf", "img2pdf": "img2pdf", "pdfplumber": "pdfplumber",
           "pdf2txt.py": "pdfminer.six", "weasyprint": "weasyprint", "cairosvg": "cairosvg", "tldr": None,
           "ipython": "ipython", "pyinstrument": "pyinstrument", "py-spy": "py-spy", "scalene": None,
           "memray": "memray", "locust": None, "alembic": "alembic", "pip-audit": "pip-audit",
           "detect-secrets": "detect-secrets", "codespell": "codespell", "pydeps": None, "diff-cover": None,
           "nbqa": "nbqa", "jupytext": "jupytext", "marimo": "marimo", "streamlit": None, "litellm": None,
           "ast-grep": "ast-grep-cli", "sg": None, "mdformat": "mdformat", "rst2html.py": "docutils"}
APT_CLI.update({"uuidgen": "uuid-runtime", "arm-none-eabi-gcc": "gcc-arm-none-eabi",
                "arm-none-eabi-size": "binutils-arm-none-eabi", "mkbitmap": "potrace", "task": "taskwarrior",
                "sqlformat": "sqlformat", "pdfjam": "texlive-extra-utils", "pdfcrop": "texlive-extra-utils",
                "ps2pdf": "ghostscript", "enscript": "enscript", "a2ps": "a2ps", "figlet": "figlet",
                "units": "units", "datamash": "datamash", "sqlitebrowser": None, "convmv": "convmv",
                "detox": "detox", "rename": "rename", "jpeginfo": "jpeginfo", "exiv2": "exiv2", "ncdu": "ncdu",
                "httpie": "httpie", "http": "httpie", "k6": None, "hugo": "hugo", "asciidoctor": "asciidoctor",
                "graphviz": "graphviz", "pdfcpu": None, "gawk": None, "z3": "z3", "minizinc": None, "glpsol": "glpk-utils",
                "cbc": "coinor-cbc", "octave": "octave", "maxima": "maxima", "gp": "pari-gp", "sage": None,
                "verilator": "verilator", "iverilog": "iverilog", "yosys": "yosys", "ngspice": "ngspice",
                "kicad-cli": None, "avr-gcc": "gcc-avr", "sdcc": "sdcc", "nasm": "nasm", "yasm": "yasm",
                "wabt": "wabt", "wasm2wat": "wabt", "wat2wasm": "wabt", "protoc": "protobuf-compiler",
                "flatc": "flatbuffers-compiler", "thrift": "thrift-compiler", "swig": "swig", "bison": "bison",
                "flex": "flex", "m4": "m4", "autoconf": "autoconf", "automake": "automake", "pkg-config": "pkg-config",
                "ccache": "ccache", "meson": "meson", "bazel": None, "buck": None, "lcov": "lcov", "gcov": "gcc",
                "cppcheck": "cppcheck", "clang-format": "clang-format", "clang-tidy": "clang-tidy", "iwyu": "iwyu",
                "sqlite3_analyzer": None, "pg_format": "pgformatter", "mysqldump": None, "ldd": None,
                "oxipng": "oxipng", "tmux": "tmux", "screen": "screen", "oiiotool": "openimageio-tools", "include-what-you-use": "iwyu",
                "memcached-tool": "memcached", "rabin2": "radare2", "r2": "radare2", "zbarcam": None})
# names observed in the S2 run whose package has a different name (checked against bookworm apt-cache, 2026-11-07)
APT_CLI.update({**{c: "openfoam" for c in "blockMesh checkMesh decomposePar simpleFoam pimpleFoam interFoam "
                                         "reconstructPar snappyHexMesh icoFoam foamToVTK paraFoam".split()},
                **{c: "dcmtk" for c in "dcmdump dcmconv dcmcjp2k dcmcjpls dcmodify dcmpschk storescu findscu movescu "
                                       "dcm2xml xml2dcm dcmj2pnm dcm2pnm img2dcm dcmdjpeg dcmcjpeg".split()},
                **{c: "sysstat" for c in "mpstat iostat pidstat sar".split()},
                **{c: "qemu-user" for c in "qemu-arm qemu-aarch64 qemu-mipsel qemu-riscv64 qemu-x86_64 qemu-mips".split()},
                **{c: "llvm" for c in "llvm-objdump llvm-nm llvm-readelf llvm-dis llvm-as llc opt llvm-mca "
                                      "llvm-config llvm-profdata llvm-cov llvm-symbolizer".split()},
                **{c: "chromium" for c in "chromium chromium-browser google-chrome google-chrome-stable".split()},
                **{c: "slurm-client" for c in "srun sbatch squeue scancel sinfo".split()},
                "wannier90.x": "wannier90", "postw90.x": "wannier90", "ss": "iproute2", "ip": "iproute2",
                "netstat": "net-tools", "ifconfig": "net-tools", "fuser": "psmisc", "killall": "psmisc",
                "pstree": "psmisc", "nix": "nix-bin", "nix-build": "nix-bin", "perf": "linux-perf"})

NPM_CLI = {"ng": "@angular/cli", "c8ctl": "@camunda8/cli", "dbml2sql": "@dbml/cli", "sql2dbml": "@dbml/cli",
           "db2dbml": "@dbml/cli", "gltf-transform": "@gltf-transform/cli", "cds": "@sap/cds-dk",
           "crowdin": "@crowdin/cli", "ionic": "@ionic/cli", "marp": "@marp-team/marp-cli", "slidev": "@slidev/cli", "vitepress": "vitepress",
           "markmap": "markmap-cli", "autocannon": "autocannon", "mustache": "mustache", "npkill": "npkill",
           "remotion": "@remotion/cli", "docsify": "docsify-cli", "mermaid": "@mermaid-js/mermaid-cli",
           "cspell": "cspell", "commitlint": "@commitlint/cli", "lint-staged": "lint-staged",
           "prettier": "prettier", "eslint": "eslint", "tsc": "typescript", "tsx": "tsx", "vitest": "vitest",
           "jest": "jest", "mmdc": "@mermaid-js/mermaid-cli", "markdownlint": "markdownlint-cli",
           "markdownlint-cli2": "markdownlint-cli2", "svgo": "svgo", "stylelint": "stylelint",
           "ts-node": "ts-node", "esbuild": "esbuild", "biome": "@biomejs/biome", "jscpd": "jscpd",
           "madge": "madge", "depcheck": "depcheck", "knip": "knip", "vite": "vite", "rollup": "rollup",
           "webpack": "webpack-cli", "c8": "c8", "nyc": "nyc", "mocha": "mocha", "ajv": "ajv-cli",
           "html-validate": "html-validate", "pa11y": None, "lighthouse": None, "playwright": None,
           "puppeteer": None, "remotion": None, "spectral": "@stoplight/spectral-cli",
           "redocly": "@redocly/cli", "openapi-generator-cli": None, "json-server": "json-server",
           "http-server": "http-server", "serve": "serve", "concurrently": "concurrently",
           "oxlint": "oxlint", "dprint": "dprint", "yaml-lint": None, "license-checker": "license-checker",
           "source-map-explorer": "source-map-explorer", "csso": "csso-cli", "terser": "terser",
           "uglifyjs": "uglify-js", "sass": "sass", "lessc": "less", "postcss": "postcss-cli",
           "tailwindcss": "tailwindcss", "marked": "marked", "markmap": None, "vega": None, "vl2svg": "vega-cli",
           "resvg": None, "tsdx": None, "turbo": None, "nx": None, "lerna": None, "pnpm": "pnpm", "yarn": None,
           "bun": None, "deno": None}

# CLIs whose core is a toolchain/runtime we do not provide -> unsupported_runtime (reason)
UNSUPPORTED_CLI = {
    **{c: "jvm" for c in "java javac mvn gradle gradlew kotlin kotlinc scala sbt lein clojure clj ant jbang".split()},
    **{c: "dotnet" for c in "dotnet msbuild nuget csc mono dnx".split()},
    **{c: "go" for c in "go gofmt golangci-lint benchstat staticcheck gopls".split()},
    **{c: "rust" for c in "cargo rustc rustup rustfmt clippy-driver wasm-pack".split()},
    **{c: "mobile_toolchain" for c in "flutter dart xcodebuild xcrun swift swiftc pod adb gradle emulator "
                                       "fastlane expo eas react-native".split()},
    **{c: "game_engine_or_3d_app" for c in "godot unity blender UnrealEditor freecad freecadcmd kicad-cli "
                                           "openscad-nightly houdini maya".split()},
    **{c: "gui_or_desktop" for c in "open osascript xdg-open code cursor obsidian zed subl pbcopy pbpaste "
                                    "screencapture shortcuts defaults launchctl".split()},
    **{c: "proprietary" for c in "matlab mathematica wolframscript stata sas spss tableau excel".split()},
    **{c: "other_runtime" for c in "bun deno elixir mix erl iex ghc cabal stack zig nim crystal julia swipl "
                                   "ocaml dune opam racket raco gleam v nimble".split()},
}
# CLIs that only make sense with network/remote services -> recorded as network tools (not installed)
NETWORK_CLI = set("""gh glab aws gcloud gsutil az kubectl helm docker docker-compose podman ssh scp sftp psql mysql
mongosh mongo redis-cli vercel netlify firebase supabase stripe heroku wrangler terraform pulumi ansible
ansible-playbook flyctl railway doctl clawhub clawdhub openclaw claude codex gemini cursor-agent ollama
huggingface-cli hf az modal replicate sentry-cli twilio slack ngrok tailscale wg dig nslookup ping traceroute nc
telnet ftp lftp whois mosh rclone s3cmd gsutil bq snowsql databricks dbt kaggle yt-dlp youtube-dl gallery-dl
spotdl instaloader npx-y aider goose opencode qwen apify browserbase playwright-cli lighthouse
uxc pilotctl""".split())

BREW_TO_APT = {"poppler": "poppler-utils", "imagemagick": "imagemagick", "ffmpeg": "ffmpeg", "pandoc": "pandoc",
               "tesseract": "tesseract-ocr", "tesseract-lang": "tesseract-ocr-all", "jq": "jq", "ghostscript": "ghostscript",
               "qpdf": "qpdf", "libreoffice": "libreoffice-core", "sox": "sox", "exiftool": "libimage-exiftool-perl",
               "graphviz": "graphviz", "ripgrep": "ripgrep", "sqlite": "sqlite3", "git": "git", "wget": "wget",
               "curl": "curl", "webp": "webp", "librsvg": "librsvg2-bin", "optipng": "optipng", "pngquant": "pngquant",
               "gifsicle": "gifsicle", "zbar": "zbar-tools", "qrencode": "qrencode", "mupdf": "mupdf-tools",
               "mupdf-tools": "mupdf-tools", "pdftk-java": "pdftk-java", "shellcheck": "shellcheck",
               "hyperfine": "hyperfine", "fd": "fd-find", "bat": "bat", "fzf": "fzf", "tree": "tree", "gnuplot": "gnuplot-nox",
               "lilypond": "lilypond", "fluid-synth": "fluidsynth", "espeak": "espeak-ng", "espeak-ng": "espeak-ng",
               "potrace": "potrace", "miller": "miller", "xmlstarlet": "xmlstarlet", "media-info": "mediainfo",
               "mediainfo": "mediainfo", "mkvtoolnix": "mkvtoolnix", "flac": "flac", "lame": "lame",
               "libheif": "libheif-examples", "vips": "libvips-tools", "graphicsmagick": "graphicsmagick",
               "p7zip": "p7zip-full", "xz": "xz-utils", "zstd": "zstd", "rsync": "rsync", "cmake": "cmake",
               "gcc": "gcc", "llvm": "clang", "node": "nodejs", "python": None, "python@3.12": None, "uv": None,
               "yq": None, "gh": None, "pnpm": None, "yarn": None, "wkhtmltopdf": "wkhtmltopdf", "openssl": "openssl",
               "tidy-html5": "tidy", "aspell": "aspell", "hunspell": "hunspell", "cloc": "cloc", "dos2unix": "dos2unix",
               "binwalk": "binwalk", "ocrmypdf": "ocrmypdf", "img2pdf": "img2pdf", "calibre": "calibre",
               "djvulibre": "djvulibre-bin", "openscad": "openscad", "r": "r-base-core", "php": "php-cli",
               "ruby": "ruby", "lua": "lua5.4", "ninja": "ninja-build", "universal-ctags": "universal-ctags",
               "jo": "jo", "gron": "gron", "pv": "pv", "parallel": "parallel", "cabextract": "cabextract",
               "texlive": "texlive-latex-base", "mactex": "texlive-latex-base", "basictex": "texlive-latex-base"}

# python packages whose core use is an online service (used for the needs_network rule)
ONLINE_PY = set("""openai anthropic boto3 botocore google-genai google-generativeai google-api-python-client
google-cloud-storage google-cloud-bigquery stripe twilio slack-sdk tweepy praw yfinance akshare tushare ccxt
alpha-vantage alpaca-trade-api pinecone pinecone-client notion-client pygithub python-telegram-bot discord.py
garminconnect python-kasa letterboxdpy mootdx tdxpy langchain-openai langchain-tavily langchain-deepseek
tavily-python serpapi firecrawl-py exa-py replicate cohere groq mistralai together ollama litellm requests httpx
aiohttp urllib3 websockets websocket-client playwright selenium pyppeteer elasticsearch redis pymongo
psycopg2-binary psycopg mysqlclient mysql-connector-python pymysql asyncpg confluent-kafka kafka-python
temporalio mcp fastmcp sentry-sdk tooluniverse spotipy googlemaps geopy""".split())

# packages that mean GPU / heavy ML / GUI runtime -> unsupported_runtime
UNSUPPORTED_PY = {
    **{p: "heavy_ml_or_gpu" for p in "torch torchvision torchaudio tensorflow tensorflow-gpu keras jax jaxlib "
                                    "transformers diffusers accelerate vllm xformers bitsandbytes ultralytics "
                                    "paddleocr paddlepaddle easyocr stable-baselines3 sentence-transformers "
                                    "faster-whisper openai-whisper whisper deepspeed peft trl scvi-tools omicverse "
                                    "rembg cudf cuopt cupy".split()},
    **{p: "gui_toolkit" for p in "pyqt5 pyqt6 pyside6 wxpython kivy pygame pyglet moderngl pyautogui".split()},
}

UNSUPPORTED_LANG = {"java": "jvm", "kotlin": "jvm", "scala": "jvm", "groovy": "jvm", "clojure": "jvm",
                    "c#": "dotnet", "csharp": "dotnet", "f#": "dotnet", "vb.net": "dotnet", ".net": "dotnet",
                    "go": "go", "golang": "go", "rust": "rust", "swift": "mobile_toolchain",
                    "objective-c": "mobile_toolchain", "dart": "mobile_toolchain", "gdscript": "game_engine_or_3d_app",
                    "elixir": "other_runtime", "erlang": "other_runtime", "haskell": "other_runtime",
                    "zig": "other_runtime", "julia": "other_runtime", "ocaml": "other_runtime",
                    "solidity": "other_runtime", "move": "other_runtime", "cairo": "other_runtime",
                    "apex": "proprietary", "abap": "proprietary", "vba": "proprietary", "matlab": "proprietary",
                    "powershell": "gui_or_desktop", "applescript": "gui_or_desktop", "autohotkey": "gui_or_desktop",
                    "luau": "game_engine_or_3d_app", "c++/cli": "dotnet"}
# languages that are fine (map to a family) or neutral
LANG_FAMILY = {"python": "py-data", "bash": None, "shell": None, "sh": None, "zsh": None, "sql": None,
               "javascript": "node", "typescript": "node", "js": "node", "ts": "node", "jsx": "node", "tsx": "node",
               "node": "node", "node.js": "node", "html": None, "css": None, "markdown": None, "json": None,
               "yaml": None, "toml": None, "xml": None, "latex": None, "regex": None, "mermaid": None,
               "jq": None, "awk": None, "sed": None, "graphql": None, "csv": None, "dockerfile": None,
               "makefile": None, "ini": None, "text": None, "plain text": None}

_TOP_PYPI: set[str] | None = None


def top_pypi() -> set[str]:
    global _TOP_PYPI
    if _TOP_PYPI is None:
        import json
        p = Path(__file__).resolve().parent / "top_pypi.json"     # popular PyPI names (typosquat check)
        _TOP_PYPI = {norm_py(r["project"]) for r in json.loads(p.read_text())["rows"]}
    return _TOP_PYPI


def norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_PIPREQS: dict[str, str] | None = None


def pipreqs_map() -> dict[str, str]:
    global _PIPREQS
    if _PIPREQS is None:
        _PIPREQS = {}
        try:
            import pipreqs  # noqa: F401  (trusted PyPI package; we only read its data file)
            p = Path(pipreqs.__file__).parent / "mapping"
            for ln in p.read_text().splitlines():
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    _PIPREQS.setdefault(k.strip(), v.strip())
        except Exception:  # noqa: BLE001
            pass
    return _PIPREQS


def import_to_dist(mod: str) -> tuple[str | None, str]:
    """-> (dist or None, how). how: override | pipreqs | same_name_popular | blocked | unknown."""
    if mod in IMPORT_OVERRIDES:
        d = IMPORT_OVERRIDES[mod]
        return (d, "override") if d else (None, "blocked")
    m = pipreqs_map().get(mod)
    if m:
        return norm_py(m), "pipreqs"
    if norm_py(mod) in top_pypi():
        return norm_py(mod), "same_name_popular"
    return None, "unknown"


BLOCKED_IMPORT_REASON = {
    **{m: "game_engine_or_3d_app" for m in "bpy bmesh mathutils bpy_extras addon_utils bge FreeCAD Part Mesh "
                                           "FreeCADGui substance_painter maya pymel hou nuke unreal c4d "
                                           "rhinoscriptsyntax Rhino pcbnew kicad_core arcpy qgis sd".split()},
    **{m: "gui_or_desktop" for m in "win32api win32com winreg _winapi AppKit Foundation objc Quartz gi dbus uno "
                                    "unohelper com comtypes pythoncom pywintypes tkinter".split()},
    **{m: "heavy_ml_or_gpu" for m in "cudf cuopt cupy pycuda tensorrt".split()},
}
