"""Keyword taxonomy for features.domain_rule (SkillGym-style 21 domains). Output uses hyphenated slugs."""
from __future__ import annotations

import re

DOMAIN_KEYWORDS: dict[str, list[str]] = {
    "software-engineering": ["code review", "refactor", "unit test", "pytest", "typescript", "javascript", "python package", "api design", "rest api", "debug", "lint", "git ", "pull request", "commit message", "react", "frontend", "backend", "web app", "database schema", "sql", "orm", "regex", "algorithm", "compiler", "software architecture", "design pattern", "ci/cd", "build system", "cli tool", "sdk", "library", "migration", "code generation", "static analysis", "type checking", "dependency", "monorepo", "node.js", "rust", "golang", "java", "c++", "django", "flask", "fastapi", "next.js", "vue", "graphql", "technical debt", "code quality", "test coverage", "tdd", "changelog", "semver", "documentation generator", "openapi"],
    "infrastructure": ["kubernetes", "docker", "terraform", "ansible", "devops", "deployment", "ci pipeline", "helm", "cloud infrastructure", "networking", "bgp", "load balancer", "nginx", "observability", "monitoring", "sre", "incident response", "on-call", "runbook", "kafka", "linux admin", "systemd", "dns", "vpn", "firewall rule", "capacity planning", "canary", "feature flag", "service mesh", "prometheus", "grafana", "sysadmin", "network automation", "cisco", "interface health", "routing"],
    "cybersecurity": ["vulnerability", "cve", "penetration", "threat model", "malware", "forensic", "security audit", "owasp", "sast", "siem", "ioc", "incident forensics", "secrets scanning", "xss", "sql injection", "cryptography", "encryption", "threat intelligence", "mitre att&ck", "soc ", "dfir", "supply chain security", "sbom", "compliance audit", "hardening"],
    "data-analytics": ["data analysis", "pandas", "dataframe", "csv", "statistics", "statistical", "visualization", "dashboard", "etl", "data pipeline", "sql query", "analytics", "regression", "hypothesis test", "a/b test", "cohort", "time series", "forecast", "kpi", "bi ", "data cleaning", "data quality", "spreadsheet analysis", "matplotlib", "seaborn", "polars", "duckdb", "data wrangling", "exploratory", "descriptive statistics", "anova", "clustering", "pivot"],
    "ml-ai-tooling": ["machine learning", "deep learning", "neural network", "pytorch", "tensorflow", "llm", "fine-tuning", "embedding", "rag ", "retrieval-augmented", "vector database", "prompt", "model training", "mlops", "huggingface", "transformers", "inference", "evaluation harness", "benchmark", "dataset curation", "scikit-learn", "xgboost", "feature engineering", "agent framework", "langchain", "computer vision", "nlp", "classification model", "model evaluation"],
    "office": ["excel", "xlsx", "docx", "word document", "powerpoint", "pptx", "pdf", "spreadsheet", "slides", "presentation", "ppt", "form filling", "libreoffice", "document conversion", "ocr", "invoice", "meeting minutes", "template", "mail merge", "csv to excel", "openpyxl", "python-docx", "python-pptx", "reportlab", "pdf extraction", "word processing"],
    "media": ["video", "audio", "image", "ffmpeg", "photo", "podcast", "subtitle", "srt", "animation", "3d", "music", "transcription", "thumbnail", "svg", "design", "graphic", "figma", "photoshop", "illustration", "color palette", "typography", "film", "screenplay", "storyboard", "mesh", "stl", "cad", "rendering", "game", "unity", "godot", "sprite", "midi", "audio processing", "opencv"],
    "marketing": ["seo", "marketing", "campaign", "ads", "advertising", "social media", "brand", "content strategy", "email marketing", "newsletter", "landing page", "conversion", "funnel", "growth", "audience", "keyword research", "copywriting", "sales", "crm", "lead generation", "competitor", "market research", "go-to-market", "customer acquisition", "geo ", "share of voice", "influencer", "ecommerce", "product listing"],
    "finance": ["finance", "financial", "accounting", "invoice", "bookkeeping", "portfolio", "stock", "trading", "investment", "budget", "tax", "audit", "ledger", "payroll", "revenue", "valuation", "dcf", "risk management", "credit", "loan", "bank", "insurance", "expense", "cash flow", "forecasting revenue", "p&l", "balance sheet", "financial statement", "reconciliation", "vendor payment", "procurement", "treasury", "crypto", "equity", "bond", "derivative"],
    "healthcare": ["clinical", "patient", "medical", "health", "healthcare", "diagnosis", "pharma", "drug", "hospital", "ehr", "fhir", "hl7", "icd-10", "nursing", "therapy", "dental", "radiology", "medication", "epidemiology", "public health", "nutrition", "fitness", "wellness", "mental health", "biomedical", "medical device", "genomics clinical"],
    "natural-science": ["biology", "chemistry", "physics", "genomics", "bioinformatics", "protein", "molecule", "astronomy", "geology", "climate", "weather", "ecology", "neuroscience", "materials science", "spectroscopy", "microscopy", "crystallography", "rdkit", "biopython", "scientific computing", "simulation", "geospatial", "gis", "remote sensing", "hydrology", "swmm", "seismic", "earth science", "ocean", "atmosphere", "dna", "sequencing", "phylogen", "quantum", "thermodynamics", "fluid", "finite element"],
    "mathematics": ["mathematics", "math", "algebra", "calculus", "theorem", "proof", "linear algebra", "optimization", "linear programming", "numerical", "combinatorics", "probability", "number theory", "geometry", "topology", "lean", "symbolic", "sympy", "matrix", "differential equation", "graph theory", "solver", "constraint", "integer programming", "scip", "ortools", "sudoku", "puzzle"],
    "productivity": ["productivity", "task management", "todo", "calendar", "planning", "habit", "note taking", "notes", "knowledge base", "workflow automation", "time tracking", "reminder", "journal", "gtd", "second brain", "personal assistant", "scheduling", "checklist", "okr", "project management", "retrospective", "meeting agenda", "standup", "decision making", "prioritization", "focus"],
    "communication": ["email", "slack", "message", "chat", "communication", "customer support", "support ticket", "inbox", "reply", "negotiation", "presentation skills", "public speaking", "feedback", "interview", "translation", "stakeholder", "announcement", "press release", "crisis communication", "community management", "moderation", "social"],
    "writing": ["writing", "essay", "blog", "article", "editing", "proofread", "copy", "storytelling", "novel", "fiction", "poetry", "grammar", "style guide", "technical writing", "documentation", "readme", "summarize", "summary", "citation", "apa", "mla", "bibliography", "manuscript", "academic writing", "paper", "ghostwrit", "humanize", "tone of voice", "report writing", "abstract"],
    "education": ["education", "teaching", "lesson plan", "curriculum", "student", "tutor", "quiz", "exam", "course", "learning", "pedagogy", "flashcard", "homework", "syllabus", "classroom", "assessment rubric", "study guide", "training material", "onboarding", "textbook", "k-12", "university"],
    "legal": ["legal", "contract", "law", "compliance", "gdpr", "privacy policy", "terms of service", "patent", "trademark", "copyright", "litigation", "regulatory", "clause", "nda", "attorney", "court", "statute", "license agreement", "due diligence", "regulation", "ada ", "accessibility compliance", "policy"],
    "manufacturing": ["manufacturing", "factory", "supply chain", "logistics", "inventory", "warehouse", "quality control", "cnc", "assembly", "bom", "procurement", "lean manufacturing", "six sigma", "production line", "mes", "plc", "industrial", "maintenance", "mrp", "vendor", "shipping", "fleet", "routing", "dispatch", "oee", "scheduling jobs", "spc", "tolerance", "gd&t"],
    "energy": ["energy", "power grid", "solar", "wind", "battery", "hvac", "electricity", "utility", "smart grid", "carbon", "emissions", "renewable", "oil and gas", "nuclear", "building energy", "heating", "thermal comfort", "load forecasting", "ev charging", "demand response", "energy efficiency", "power system", "heat pump", "dispatch optimization", "photovoltaic"],
    "robotics": ["robot", "ros", "slam", "kinematics", "manipulator", "drone", "uav", "autonomous vehicle", "motion planning", "pid controller", "control system", "mechatronics", "gazebo", "path planning", "adaptive cruise", "vehicle dynamics", "lidar", "sensor fusion", "pose estimation", "trajectory", "servo", "embedded", "firmware", "arduino"],
}
_NORM = {k: [(kw, re.compile(r"(?<![a-z0-9])" + re.escape(kw.strip()) + (r"" if kw.endswith(" ") else r"(?![a-z0-9])"), re.I)) for kw in v] for k, v in DOMAIN_KEYWORDS.items()}


def classify(name: str, description: str, headings: str, body_head: str) -> str:
    fields = [(name.replace("-", " ").replace("_", " "), 4.0), (description, 3.0), (headings, 2.0), (body_head, 1.0)]
    scores = {}
    for dom, pats in _NORM.items():
        sc = 0.0
        for kw, pat in pats:
            for txt, w in fields:
                if txt and pat.search(txt):
                    sc += w * (1.0 + 0.15 * (len(kw.split()) - 1))
        if sc:
            scores[dom] = sc
    if not scores:
        return "other"
    order = sorted(scores.items(), key=lambda kv: (-kv[1], list(DOMAIN_KEYWORDS).index(kv[0])))
    best_dom, best = order[0]
    second = order[1][1] if len(order) > 1 else 0.0
    # v2: a label needs both a minimum score and a margin over the runner-up (reviews found ~20-30% mislabels)
    if best < MIN_SCORE or second > MARGIN * best:
        return "other"
    return best_dom


MIN_SCORE = 4.0
MARGIN = 0.7
