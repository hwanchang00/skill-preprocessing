"""SBX_* rules: can the skill be executed to completion in an offline CPU-only Linux container?

Precision matters (volume), so every rule is context aware:
  * "exec" mask  = fenced code (shell/python/js/...), inline code spans, command-like prose lines, script files
  * "exec_nc"    = same, comments (and python docstrings) blanked -> used for URL detection
  * "prose" mask = non-code text (used for requirement phrases)
  * negation window ("do not", "never", "no ... required", "optional", ...) on prose-ish advice.
Platform files (_meta.json, skill-card.md) are skipped here.
"""
from __future__ import annotations

import ast
import re
import sys

from .core import Collector, scan
from .textutil import DATA, EXEC, PROSE, TF, negated

I = re.I


def _c(p, f=I):
    return re.compile(p, f)


# ═══ network ════════════════════════════════════════════════════════════════
URL_RE = re.compile(r"\b(?:https?|wss?|ftp|sftp)://([^\s/?#\"'<>)\]\\}`,;]+)([^\s\"'<>)\]\\`]*)", re.I)
_NS_HOSTS = (
    "w3.org", "schemas.openxmlformats.org", "schemas.microsoft.com", "purl.org", "purl.oclc.org", "xmlns.com",
    "json-schema.org", "schema.org", "opengis.net", "sitemaps.org", "oasis-open.org", "java.sun.com", "xmlpull.org",
    "ns.adobe.com", "openoffice.org", "apple.com/dtds", "relaxng.org", "docbook.org", "xml.org", "ecma-international.org",
    "iana.org", "ietf.org", "rfc-editor.org", "creativecommons.org", "spdx.org", "opensource.org", "gnu.org/licenses",
    "apache.org/licenses", "mozilla.org/mpl", "adobe.com/xap", "iptc.org", "dublincore.org", "gsma.com",
    "maven.apache.org/xsd", "springframework.org", "xmlsoap.org", "wsdl", "ogc.org", "xsd",
)
_PLACEHOLDER_HOST = re.compile(
    r"(?:^|\.)(?:example|yourdomain|your-domain|mydomain|my-domain|domain|yoursite|your-site|mysite|my-site|site|website|"
    r"company|acme|foo|bar|baz|test|testing|host|hostname|server|abc|xyz|sample|demo|dummy|placeholder|target|victim|"
    r"yourcompany|your-company|mycompany|myapp|my-app|yourapp|your-app|app|api|service|myservice|your-service|"
    r"your-server|yourserver|myserver|my-server|your-api|myapi|my-api|your-host|yourhost|example-api|someapi|someservice|"
    r"somesite|some-site|some-host|tenant|your-tenant|instance|your-instance|org|yourorg|your-org|myorg|my-org|xx|xxx|"
    r"foo-bar|mydomain|subdomain|sub|www|internal|intranet|corp|corporate|private|staging|stage|dev|prod|local|localhost)"
    r"(?:[-_]\w+)*\.(?:com|org|net|io|dev|co|app|ai|tld|local|test|invalid|example|edu|internal|corp|lan|cloud|xyz|info|localhost)$",
    re.I,
)
_PH2 = re.compile(r"^(?:your|my|the|some|<|\{|\$|%|\[|x{2,}|\.{3}|ip[-_]address|hostname|domain)", re.I)
_PH3 = re.compile(r"\.(?:test|example|invalid|localhost|local|internal|lan|home\.arpa|svc|cluster\.local|corp|intranet)$", re.I)
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def host_is_local(host: str) -> bool:
    h = host.lower().strip("[]")
    if "@" in h:
        h = h.split("@", 1)[1]
    h = h.split(":", 1)[0] if not h.startswith("[") and h.count(":") == 1 else h
    if not h:
        return True
    if any(c in h for c in "<>{}$%*[]|\\") or "..." in h:
        return True
    if h in ("localhost", "0.0.0.0", "::1", "::", "host.docker.internal", "ip", "host", "hostname") or h.startswith("127."):
        return True
    if "." not in h:                       # docker service names, bare hosts
        return True
    if _IPV4.match(h):
        try:
            a, b = int(h.split(".")[0]), int(h.split(".")[1])
        except ValueError:
            return True
        return a in (10, 127, 0) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254) or h.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "1.2.3.", "1.1.1.1", "8.8.8.8"))
    if _PH2.match(h) or _PH3.search(h) or _PLACEHOLDER_HOST.search(h):
        return True
    for ns in _NS_HOSTS:
        if h == ns or h.endswith("." + ns) or h.startswith(ns):
            return True
    return False


def url_is_remote(m) -> bool:
    host, rest = m.group(1), m.group(2)
    if host_is_local(host):
        return False
    h = host.lower()
    for ns in _NS_HOSTS:
        if "/" in ns and (h + rest.lower()).startswith(ns):
            return False
    return True


API_LIKE = re.compile(
    r"^(?:api|apis|rest|graph|gateway|openapi|developer|developers|dev-api|v\d+|ws|stream|streaming|rpc|gql|graphql|hooks|webhook|oauth|auth|login|accounts)[-\w]*\.|"
    r"\.(?:googleapis|amazonaws|azure-api|azurewebsites|azure|windows|cloudfunctions|herokuapp|vercel|netlify|workers|supabase|firebaseio|firebaseapp|appspot|run|"
    r"onrender|fly|railway|digitaloceanspaces|cloudfront|execute-api)\.(?:com|net|app|dev|io)|"
    r"^(?:graph|login|oauth2?|hooks|slack|discord(?:app)?|api)\.(?:slack|discord|microsoft|facebook|github|twitter|x|openai|anthropic|stripe)\.",
    re.I,
)
API_PATH = re.compile(r"^/(?:api|v\d+|rest|graphql|oauth2?|_api|services|webhooks?)(?:/|$|\?)", re.I)

CALL_RE = re.compile(
    r"\b(?:requests\.(?:get|post|put|delete|patch|head|request|Session)|httpx\.(?:get|post|put|delete|patch|AsyncClient|Client|request|stream)|"
    r"aiohttp\.(?:ClientSession|request)|urlopen|urlretrieve|urllib\.request|urllib2\.|http\.client|HTTPSConnection|HTTPConnection|"
    r"fetch[ \t]*\(|axios(?:\.(?:get|post|put|delete|patch|request)|[ \t]*\()|got(?:\.(?:get|post|put|delete))?[ \t]*\([\"'`]|"
    r"node-fetch|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|wget\.download|pd\.read_(?:csv|json|html|excel|parquet)[ \t]*\([ \t]*[\"']https?://|"
    r"urlopen|websockets?\.(?:connect|create_connection)|WebSocket[ \t]*\(|XMLHttpRequest|ky\.(?:get|post)|superagent|"
    r"socket\.create_connection|smtplib\.SMTP|ftplib\.FTP|paramiko\.SSHClient|\.get\([ \t]*[\"']https?://|\.post\([ \t]*[\"']https?://)",
    re.I,
)
CURL_RE = re.compile(r"(?<![\w./-])(?:curl|wget|http|https|xh)(?:\.exe)?[ \t]+(?!--help|--version|-V\b|-h\b)(?=[^\n]*)", re.I)
CURL_WORD = re.compile(r"(?<![\w./-])(?:curl|wget)(?:\.exe)?[ \t]+[^\n]*")
GH_RE = re.compile(r"(?<![\w./-])gh[ \t]+(?:api|pr|issue|repo|run|release|auth|workflow|gist|search|project|label|secret|variable|codespace|cache)\b")
GIT_REMOTE_RE = re.compile(r"(?<![\w./-])git[ \t]+(?:-C[ \t]+\S+[ \t]+)?(clone|push|pull|fetch|ls-remote|submodule[ \t]+update|remote[ \t]+(?:add|update))\b([^\n]*)")
DOCKER_PULL_RE = re.compile(r"(?<![\w./-])docker(?:-compose)?[ \t]+(?:image[ \t]+)?(?:pull|push|login)\b|(?<![\w./-])docker[ \t]+compose[ \t]+pull\b")
INSTALL_LINE = re.compile(
    r"(?<![\w./-])(?:pip3?|python3?[ \t]+-m[ \t]+pip|uv[ \t]+pip|uv[ \t]+add|uv[ \t]+tool|poetry[ \t]+add|conda|mamba|npm|pnpm|yarn|bun|npx|uvx|bunx|apt(?:-get)?|apk|yum|dnf|brew|cargo|go|gem|composer|dotnet|nuget|choco|winget|pipx|Rscript|R)[ \t]+"
    r"(?:-[-\w]+[ \t]+)*(?:install|i|add|get|tap|update|upgrade|tool|-e|-q|-c)\b",
    re.I,
)
INSTALL_EXPLICIT = re.compile(
    r"(?<![\w./-])(?:pip3?[ \t]+install|python3?[ \t]+-m[ \t]+pip[ \t]+install|uv[ \t]+(?:pip[ \t]+install|add|tool[ \t]+install|sync)|poetry[ \t]+(?:add|install)|(?:conda|mamba)[ \t]+(?:install|create|env[ \t]+create)|"
    r"(?:npm|pnpm|yarn|bun)[ \t]+(?:install|i|add|ci|global[ \t]+add)\b|npx[ \t]+(?:-y[ \t]+|--yes[ \t]+)?[@\w]|uvx[ \t]+[@\w]|bunx[ \t]+[@\w]|pipx[ \t]+(?:install|run)|"
    r"apt(?:-get)?[ \t]+install|apk[ \t]+add|(?:yum|dnf)[ \t]+install|brew[ \t]+(?:install|tap)|cargo[ \t]+(?:install|add)|go[ \t]+(?:install|get)|gem[ \t]+install|composer[ \t]+(?:require|install)|"
    r"dotnet[ \t]+(?:add[ \t]+package|tool[ \t]+install)|(?:choco|winget)[ \t]+install|R[ \t]+-e[ \t]+[\"']install\.packages|install\.packages[ \t]*\()",
    re.I,
)
BREW_RE = re.compile(r"(?<![\w./-])brew[ \t]+(?:install|tap)\b", re.I)
NONBREW_INSTALL = re.compile(r"(?<![\w./-])(?:apt(?:-get)?[ \t]+install|pip3?[ \t]+install|npm[ \t]+install|apk[ \t]+add|yum[ \t]+install|dnf[ \t]+install|cargo[ \t]+install|go[ \t]+install|uv[ \t]+pip|conda[ \t]+install)", re.I)

WEBTOOL_PATTERNS = [
    _c(r"\bWebSearch\b|\bWebFetch\b|\bweb[_ -]?search\b(?!\s*(?:results?[ \t]+(?:are|were)[ \t]+not))|\bweb[_ -]?fetch\b|\bbrave[_ -]?search\b|\bgoogle[_ -]?search\b|\bbing[_ -]?search\b|\bduckduckgo\b"),
    _c(r"\bsearch(?:ing)?[ \t]+(?:the[ \t]+)?(?:web|internet|net|online|google)\b|\bsearch[ \t]+online\b|\bbrows(?:e|ing)[ \t]+(?:to|the[ \t]+(?:web|internet)|online|websites?|the[ \t]+site)\b|\bgoogl(?:e|ing)[ \t]+(?:it|for|the)\b|\bonline[ \t]+research\b|\b(?:look|looking)[ \t]+(?:it[ \t]+)?up[ \t]+(?:online|on[ \t]+the[ \t]+(?:web|internet))\b"),
    _c(r"\bweb[ \t-]*scrap\w*\b|\bscrap(?:e|es|ing)[ \t]+(?:the[ \t]+|a[ \t]+|any[ \t]+)?(?:web|websites?|pages?|urls?|sites?|data[ \t]+from)\b|\bcrawl(?:s|ing)?[ \t]+(?:the[ \t]+|a[ \t]+|any[ \t]+|all[ \t]+|each[ \t]+|your[ \t]+)?(?:web|websites?|sites?|pages?|urls?|links?|domains?|internet)\b|\bweb[ \t]+crawler\b|\bspider(?:ing)?[ \t]+(?:the[ \t]+)?(?:web|site)\b"),
    _c(r"\breal[ -]?time[ \t]+(?:prices?|quotes?|market|news|weather|stock|web|search[ \t]+results?|data[ \t]+from)\b|\blive[ \t]+(?:prices?|market|quotes?|scores?|news|weather|stock)\b|\blatest[ \t]+(?:news|prices?|information|data)[ \t]+(?:from|on)[ \t]+the[ \t]+(?:web|internet)\b|\bup[- ]to[- ]date[ \t]+(?:information|data)[ \t]+(?:from|on)[ \t]+the[ \t]+(?:web|internet)\b"),
    _c(r"\bfetch(?:es|ing)?[ \t]+(?:the[ \t]+|a[ \t]+)?(?:url|page|webpage|web[ \t]+page|website|content[ \t]+from[ \t]+(?:the[ \t]+)?(?:web|url|internet)|data[ \t]+from[ \t]+(?:the[ \t]+)?(?:api|web|internet|url))\b|\bdownload(?:s|ing)?[ \t]+(?:the[ \t]+|a[ \t]+)?(?:page|webpage|website|data[ \t]+from[ \t]+(?:the[ \t]+)?(?:web|internet|api|url))\b|\b(?:requires?|needs?|needing|must[ \t]+have)[ \t]+(?:an?[ \t]+)?(?:internet|network|online)[ \t]+(?:access|connection|connectivity)\b|\binternet[ \t]+(?:access|connection|connectivity)[ \t]+(?:is[ \t]+)?(?:required|needed)\b"),
]
NET_FM_TOOLS = re.compile(r"\b(?:WebFetch|WebSearch)\b", re.I)

# ═══ external services ══════════════════════════════════════════════════════
# (label, regex). `cs` = case sensitive pattern (ambiguous words).
_SVC_CI = [
    ("slack", r"\bslack\.com\b|\bslack[ \t-]+(?:api|bots?|webhooks?|app|integration|notifications?|mcp|cli|sdk|commands?)\b|\bslackbot\b|\bslack_\w+"), ("gmail", r"\bgmail\b"), ("google-workspace", r"\bgoogle[ \t-]+(?:drive|sheets?|docs|calendar|workspace|cloud|analytics|search[ \t]+console|ads|maps|tasks|forms|slides|meet|contacts|photos|chat|classroom|bigquery)\b|\bgdrive\b|\bgcal\b|\bgsheets?\b|\bgoogle[ \t]+apis?\b"),
    ("notion", r"\bnotion\.so\b|\bnotion[ \t]+(?:api|pages?|databases?|workspace|integration|mcp|sdk|client|blocks?|tasks?|docs?|sync|notes?|wiki)\b|\bnotion-\w+"),
    ("jira", r"\bjira\b"), ("confluence", r"\bconfluence\b"), ("linear", r"\blinear(?:\.app)?[ \t]+(?:issues?|api|mcp|workspace|tickets?|cli|projects?|app)\b|\blinear-cli\b|\blinear_api"),
    ("asana", r"\basana\b"), ("trello", r"\btrello\b"), ("airtable", r"\bairtable\b"), ("hubspot", r"\bhubspot\b"), ("salesforce", r"\bsalesforce\b"),
    ("zendesk", r"\bzendesk\b"), ("shopify", r"\bshopify\b"), ("stripe", r"\bstripe(?:\.com)?[ \t]+(?:api|payments?|checkout|webhooks?|billing|customers?|connect|dashboard|cli|sdk|integration)\b|\bstripe-\w+|\bstripe_\w+"),
    ("twilio", r"\btwilio\b"), ("discord", r"\bdiscord(?:\.py|\.js|app\.com)\b|\bdiscord[ \t-]+(?:api|bots?|webhooks?|mcp|cli|sdk)\b"), ("telegram", r"\btelegram[ \t-]+(?:api|bots?|webhooks?|mcp|cli|sdk)\b|\bt\.me/|\btelegram_\w+|\btelegraf\b"), ("whatsapp", r"\bwhats[ \t]?app\b"),
    ("wechat", r"\bwe[ \t]?chat\b|\bweixin\b|微信|企业微信"), ("feishu", r"\bfeishu\b|\blark(?:suite)?[ \t]+(?:api|bot|docs?|sheets?|base|suite|open)\b|飞书"), ("dingtalk", r"\bdingtalk\b|钉钉"),
    ("twitter", r"\btwitter\b|\btweets?\b|\btweepy\b|\bx\.com\b|\bx[ \t]+(?:api|\(formerly[ \t]+twitter\))|\bx/twitter\b"), ("reddit", r"\breddit\b|\bpraw\b"), ("linkedin", r"\blinkedin\b"),
    ("instagram", r"\binstagram\b"), ("tiktok", r"\btik[ \t]?tok\b"), ("facebook", r"\bfacebook[ \t]+(?:ads?|api|pages?|graph|marketing|messenger|login|pixel|groups?|posts?|business)\b|\bmeta[ \t]+(?:ads|graph|business)\b"), ("pinterest", r"\bpinterest\b"),
    ("youtube", r"\byoutube\b|\byt-dlp\b|\byt_dlp\b"), ("spotify", r"\bspotify\b"), ("twitch", r"\btwitch\b"),
    ("github", r"\bgithub\b|\bgh[ \t]+(?:api|pr|issue)\b"), ("gitlab", r"\bgitlab\b"), ("bitbucket", r"\bbitbucket\b"),
    ("vercel", r"\bvercel\b"), ("netlify", r"\bnetlify\b"), ("cloudflare", r"\bcloudflare\b"), ("heroku", r"\bheroku\b"), ("fly", r"\bfly\.io\b|\bflyctl\b"), ("railway", r"\brailway(?:\.app)?[ \t]+(?:deploy|project|cli)\b"),
    ("aws", r"\baws\b|\bamazon[ \t]+(?:s3|ec2|web[ \t]+services|bedrock|ses|sns|sqs|lambda|cloudfront|rds|dynamodb|sagemaker)\b|\bs3[ \t]+bucket|\bec2\b|\bcloudformation\b|\bdynamodb\b|\bsagemaker\b|\bbedrock\b"),
    ("gcp", r"\bgcp\b|\bgoogle[ \t]+cloud\b|\bgcloud\b|\bvertex[ \t]+ai\b|\bcloud[ \t]+run\b|\bcloud[ \t]+functions?\b"), ("azure", r"\bazure\b"),
    ("firebase", r"\bfirebase\b"), ("supabase", r"\bsupabase\b"), ("snowflake", r"\bsnowflake\b"), ("bigquery", r"\bbigquery\b"), ("databricks", r"\bdatabricks\b"),
    ("openai", r"\bopenai\b|\bchatgpt\b|\bgpt-[345]\b|\bgpt-4o\b|\bgpt[ \t]+image\b|\bdall-?e\b|\bsora\b"), ("anthropic", r"\banthropic\b"), ("gemini", r"\bgemini[ \t]+(?:api|cli|pro|flash|ultra|nano|model|image|\d)|\bgemini-\d|\bgoogle[ \t-]+generativeai\b|\bnano[ \t]+banana\b|\bgenai\b"),
    ("replicate", r"\breplicate\.com\b|\breplicate[ \t]+(?:api|model|prediction)s?\b|\breplicate_api|\breplicate\.run\b"), ("huggingface", r"\bhugging[ \t]?face[ \t]+(?:inference|hub|api|endpoints?|spaces?)\b|\bhf[ \t]+inference\b|\bhuggingface_hub\b|\bhf_token\b"),
    ("elevenlabs", r"\beleven[ \t]?labs\b"), ("tavily", r"\btavily\b"), ("serpapi", r"\bserp[ \t]?api\b"), ("brave", r"\bbrave[ \t]+(?:search|api)\b|\bbrave_api"), ("exa", r"\bexa(?:\.ai|[ \t]+(?:ai|search|api))\b|\bexa-py\b|\bexa_api"),
    ("firecrawl", r"\bfirecrawl\b"), ("apify", r"\bapify\b"), ("zapier", r"\bzapier\b"), ("n8n", r"\bn8n\b"), ("make", r"\bmake\.com\b|\bintegromat\b|\bifttt\b"),
    ("polymarket", r"\bpolymarket\b|\bkalshi\b"), ("binance", r"\bbinance\b"), ("coinbase", r"\bcoinbase\b"), ("kraken", r"\bkraken[ \t]+(?:api|exchange)\b|\bbybit\b|\bokx\b|\bkucoin\b|\bbitget\b|\bhyperliquid\b|\buniswap\b|\bpancakeswap\b|\bjupiter[ \t]+(?:swap|dex|aggregator)\b|\braydium\b|\bpump\.fun\b|\bdexscreener\b|\bcoingecko\b|\bcoinmarketcap\b|\betherscan\b"),
    ("broker", r"\balpaca[ \t]+(?:api|markets|trading|paper)\b|\binteractive[ \t]+brokers\b|\bibkr\b|\brobinhood\b|\btradier\b|\bschwab[ \t]+api\b|\bbroker[ \t]+api\b|\btrading[ \t]+api\b|\bplaid\b|\bpaypal\b|\bwise[ \t]+api\b|\bvenmo\b|\bquickbooks\b|\bxero\b|\bfreshbooks\b|\bbrex\b|\bramp\b(?=[ \t]+(?:api|card|expense))"),
    ("home-assistant", r"\bhome[ \t-]?assistant\b|\bhomekit\b|\bphilips[ \t]+hue\b|\balexa\b|\bsonos\b|\bsmartthings\b|\bsmart[ \t]+home\b|\bhomebridge\b|\bmqtt\b(?=.*\bbroker\b)"),
    ("teams-office365", r"\bmicrosoft[ \t]+(?:teams|graph|365|outlook)\b|\boffice[ \t]*365\b|\bm365\b|\bsharepoint\b|\bonedrive\b|\boutlook\b|\bexchange[ \t]+online\b|\bms[ \t]+graph\b"), ("dropbox", r"\bdropbox\b|\bbox\.com\b|\bevernote\b|\btodoist\b|\bclickup\b|\bmonday\.com\b|\bbasecamp\b|\bcalendly\b|\bzoom[ \t]+(?:api|meeting|webhook|sdk)s?\b|\bfigma\b|\bcanva\b|\bmiro\b|\bwebflow\b|\bwordpress(?:\.com)?[ \t]+(?:api|rest|site)\b|\bwoocommerce\b|\bsubstack\b|\bmedium\.com\b|\bghost[ \t]+(?:admin|content)[ \t]+api\b|\bbuffer\b(?=[ \t]+(?:api|post|schedul))|\bhootsuite\b|\bmailchimp\b|\bsendgrid\b|\bmailgun\b|\bresend\b(?=[ \t]+(?:api|email))|\bpostmark\b|\bintercom\b|\bdrift\b(?=[ \t]+(?:api|chat))|\bmixpanel\b|\bposthog\b|\bsentry\b|\bdatadog\b|\bpagerduty\b|\bnew[ \t]+relic\b|\bsplunk\b|\bokta\b|\bauth0\b|\bclerk\b(?=[ \t]+(?:api|auth))|\bahrefs\b|\bsemrush\b|\bgoogle[ \t]+analytics\b|\bgoogle[ \t]+ads\b|\bmeta[ \t]+ads\b|\bsearch[ \t]+console\b"),
    ("vectordb-saas", r"\bpinecone\b|\bweaviate[ \t]+cloud\b|\bqdrant[ \t]+cloud\b|\bmongodb[ \t]+atlas\b|\bplanetscale\b|\bneon\.tech\b|\bturso\b|\bupstash\b|\bconvex\b(?=[ \t]+(?:db|backend|mutation|query))|\bredis[ \t]+cloud\b|\bdeepgram\b|\bassemblyai\b|\bgroq\b|\bmistral[ \t]+(?:api|ai)\b|\bcohere\b|\bperplexity\b|\bopenrouter\b|\btogether[ \t]+ai\b|\bfireworks[ \t]+ai\b|\bdeepseek[ \t]+api\b|\bxai\b(?=[ \t]+(?:api|grok))|\bgrok[ \t]+api\b|\bmoonshot\b|\bkimi\b|\bqwen[ \t]+api\b|\bdashscope\b|\bminimax\b|\bzhipu\b|\bbigmodel\b|\bsiliconflow\b|\blangsmith\b|\bweights[ \t]*&[ \t]*biases\b|\bwandb\b|\bmlflow[ \t]+(?:server|tracking[ \t]+server)\b|\bcomet[ \t]+ml\b"),
    ("genai-saas", r"\bmidjourney\b|\bsuno\b|\brunway(?:ml)?\b|\bkling\b|\bluma[ \t]+(?:ai|dream)\b|\bpika[ \t]+labs\b|\bheygen\b|\bd-id\b|\bsynthesia\b|\bseedance\b|\bimagen[ \t]?\d?\b|\bveo[ \t]?\d(?:\.\d)?\b|\bsora[ \t]?\d?\b|\bdall-?e\b|\bhiggsfield\b|\bmuapi\b|\bfal\.ai\b|\bfal-ai\b|\bfalai\b|\bgenmedia\b|\binference\.sh\b|\binfsh\b|\bbelt[ \t]+(?:login|app[ \t]+run)\b|\bnano[ \t]+banana\b|\bblack[ \t]+forest[ \t]+labs\b|\bflux[ \t.-]?(?:\d|pro\b|dev\b|schnell\b|kontext\b)|\bbfl\.ai\b"),
    ("ota-saas", r"\bpushy\b|\bcresc\b|\bgjalla\b|\bconvex[ \t]+(?:deploy|import|export|run|dashboard)\b|\bnpx[ \t]+convex\b|\brube(?:\.app)?\b|\bcomposio\b|\bstructsd\b|\bnorman[ \t-]+(?:finance|mcp)\b|\bagent[- ]to[- ]agent[ \t]+(?:messaging|communication|relay)\b|\b(?:ota|over-the-air|hot[ \t-]?update)\b[^\n]{0,80}\b(?:dashboard|appkey|upload|service)\b"),
    ("apple-apps", r"\bapple[ \t]+(?:notes|reminders|calendar|mail|music|messages|shortcuts|contacts|health|photos)\b|\bimessage\b|\bthings[ \t]*3\b|\bobsidian[ \t]+(?:sync|publish)\b|\bbear[ \t]+notes\b|\bomnifocus\b"),
]
# v3: hosted vendors / cloud SaaS / live trading platforms listed by the round-2 reviews (name / description hits fail without an integration cue)
_SVC_CI.append(("saas-v3", r"\boracle[ \t]+(?:ai[ \t]+studio|fusion|cloud|apex|database[ \t]+cloud)\b|\bfusion[ \t]+(?:cloud|applications?|erp|hcm|scm)\b|\bsap[ \t]+(?:btp|business[ \t]+technology[ \t]+platform|cloud[ \t]+integration|integration[ \t]+suite)\b|\bcognite\b|\bscapi\b|\bsalesforce[ \t]+commerce[ \t]+cloud\b|\bpatsnap\b|\binfracost\b|\bprospeo\b|\bfull-?enrich\b|\bextruct\b|\bwoopsocial\b|\bmotherduck\b|\bphantra\b|\bphantombuster\b|\brocket-?reach\b|\bzoom-?info\b|\blusha\b|\bjotform\b|\bmailerlite\b|\bfreshdesk\b|\bclaw-?link\b|\bsuperior[ \t]+trade\b|\bbacktest_status\b|\bwren[ \t]+(?:engine|ai)\b"))
_SVC_CS = [
    ("slack", r"\bSlack\b"), ("discord", r"\bDiscord\b"), ("telegram", r"\bTelegram\b"), ("notion", r"\bNotion\b"), ("linear", r"\bLinear\b(?=[ \t]+(?:issue|ticket|app|workspace|API|MCP|CLI|project))"), ("exa", r"\bExa(?=[ \t]+(?:AI|Search|API|MCP)\b)"), ("brave", r"\bBrave\b(?=[ \t]+(?:Search|API))"),
    ("gemini", r"\bGemini\b"), ("replicate", r"\bReplicate\b(?=[ \t]+(?:API|model|\.com|prediction))"), ("zoom", r"\bZoom\b(?=[ \t]+(?:API|meeting|Meetings|call))"),
    ("x", r"\bX\b(?=[ \t]+\((?:formerly[ \t]+)?Twitter\)|[ \t]+API\b|/Twitter)"),
    ("saas-v3", r"\bOCI\b(?![ \t-]*(?:image|container|compliant|spec|runtime|registry|artifact|layout|format|bundle))|\bSLAS\b"),
]
SERVICE_RES = [(lbl, re.compile(p, re.I)) for lbl, p in _SVC_CI] + [(lbl, re.compile(p)) for lbl, p in _SVC_CS]
# frontmatter requires.* tokens that name services (bins/config/env)
SVC_ENV_HINT = re.compile(r"(?:slack|discord|telegram|whatsapp|notion|gmail|google|gcp|aws|azure|openai|anthropic|gemini|github|gitlab|jira|linear|asana|trello|airtable|hubspot|salesforce|stripe|twilio|shopify|twitter|reddit|youtube|spotify|supabase|firebase|vercel|netlify|cloudflare|tavily|serp|brave|exa|firecrawl|apify|zapier|n8n|binance|coinbase|polymarket|elevenlabs|replicate|huggingface|hf_|mailchimp|sendgrid|dropbox|zoom|figma|canva|sentry|datadog|snowflake|bigquery|databricks)", re.I)

# ═══ credentials ════════════════════════════════════════════════════════════
_ENV_SUFFIX = r"(?:API_?KEY|APIKEY|ACCESS_?KEY(?:_ID)?|SECRET(?:_KEY|_ACCESS_KEY)?|CLIENT_SECRET|_TOKEN|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|BOT_TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|DEPLOY_KEY|DEPLOY_TOKEN|PREVIEW_KEY|API_TOKEN|API_SECRET|CREDENTIALS|CLIENT_ID_SECRET|WEBHOOK_URL|SECRET_TOKEN|SIGNING_SECRET|SERVICE_ACCOUNT_KEY)"
ENV_NAME = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*" + _ENV_SUFFIX + r"\b")
_ENV_BAD_PREFIX = re.compile(r"^(?:MAX|MIN|NUM|N|TOTAL|PAD|EOS|BOS|UNK|MASK|CLS|SEP|SPECIAL|START|END|NEXT|PREV|REPLACE|TEXT|IMAGE|VIDEO|AUDIO|INPUT|OUTPUT|PROMPT|COMPLETION|CONTEXT|CSRF|XSRF|STOP|IGNORE|SKIP|DEFAULT|TOKEN|NEW|OLD|FIRST|LAST|LEFT|RIGHT|ID|MAX_NEW)_")
_ENV_BAD_NAME = {"API_KEY_HERE", "YOUR_API_KEY", "YOUR_TOKEN", "YOUR_SECRET", "YOUR_PASSWORD", "YOUR_API_TOKEN", "API_KEY_NAME", "SECRET_KEY_BASE"}
_CRED_NAME = re.compile(r"(?:^|_)(?:API_?KEY|APIKEY|ACCESS_?KEY(?:_ID)?|SECRET(?:_KEY|_ACCESS_KEY)?|CLIENT_SECRET|TOKEN|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|BOT_TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|DEPLOY_KEY|DEPLOY_TOKEN|PREVIEW_KEY|API_TOKEN|API_SECRET|CREDENTIALS?|SIGNING_SECRET|SERVICE_ACCOUNT_KEY|WEBHOOK_URL|SECRET_TOKEN|AUTH_KEY|ACCOUNT_KEY|SUBSCRIPTION_KEY)$")
ENV_USE = re.compile(
    r"(?:\bexport[ \t]+|\bset[ \t]+|\$env:|\$\{?|\bprocess\.env\.?\[?[\"']?|\bos\.environ(?:\.get)?[\[(][ \t]*[\"']|\bos\.getenv\([ \t]*[\"']|\bENV\[[\"']|\bDeno\.env\.get\([\"']|\bgetenv\([\"']|\bSystem\.getenv\([\"']|\benv::var\([\"']|\bos\.Getenv\([\"']|\bENV[ \t]+|\bARG[ \t]+|\b--env[ \t]+|\b-e[ \t]+|^[ \t]*|\bexport\b[^\n=]*[ \t]|\benv:[ \t]*|[\"'`]|\bdotenv\b[^\n]{0,30})"
    r"([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|API_?KEY|TOKEN|SECRET|PASSWORD)\b",
    re.M,
)
CRED_PROSE_NOUN = r"(?:api[ \t_-]?keys?|apikeys?|access[ \t-]?tokens?|auth(?:entication)?[ \t-]?tokens?|bearer[ \t]+tokens?|secret[ \t]+keys?|personal[ \t]+access[ \t]+tokens?|\bPATs?\b|client[ \t]+secrets?|app[ \t]+passwords?|api[ \t]+tokens?|oauth[ \t]+tokens?|bot[ \t]+tokens?|service[ \t]+account(?:[ \t]+key|[ \t]+json)?|credentials?\b[ \t]+(?:file|json)|access[ \t]+keys?|subscription[ \t]+keys?|license[ \t]+keys?|webhook[ \t]+urls?)"
CRED_PROSE = [
    re.compile(r"\b(?:set|configure|provide|enter|add|obtain|get|generate|supply|paste|insert|export|requires?|required|needs?|need|must[ \t]+have|have|include|pass|store|create|register[ \t]+for|sign[ \t]+up[ \t]+for|authenticate[ \t]+with)\b[^\n.]{0,40}\b(?:your|an?|the|valid|a[ \t]+valid|its)[ \t]+(?:\w+[ \t]+){0,2}" + CRED_PROSE_NOUN, re.I),
    re.compile(r"\b(?:your|valid)[ \t]+(?:\w+[ \t]+){0,2}" + CRED_PROSE_NOUN + r"\b[^\n.]{0,30}\b(?:is[ \t]+)?(?:required|needed|must|should[ \t]+be[ \t]+(?:set|configured|provided))", re.I),
    re.compile(r"\b(?:credentials|api[ \t]+key|access[ \t]+token)[ \t]+(?:is|are)[ \t]+(?:required|needed)\b", re.I),
    re.compile(r"\bOAuth[ \t]?2?\b[^\n]{0,60}\b(?:consent|authori[sz]ation[ \t]+code|redirect|credentials|client[ \t]+(?:id|secret)|authori[sz]e[ \t]+(?:the|your|this)|device[ \t]+code|refresh[ \t]+token)\b|\bOAuth[ \t]*2?[ \t]+(?:flow|login|authentication)[ \t]+(?:with|to|for)[ \t]+(?:your|the)\b", re.I),
    re.compile(r"\b(?:log[ \t]*in|sign[ \t]*in|authenticate)[ \t]+(?:to|with|into)[ \t]+your\b|\b(?:need|must|have|required|ought)[ \t]+to[ \t]+(?:log[ \t]*in|sign[ \t]*in|login|authenticate)\b|\b(?:must|need[ \t]+to|should)[ \t]+(?:be[ \t]+)?(?:logged|signed)[ \t]+in\b|\bbefore[ \t]+(?:using|running)[^\\n]{0,40}\\b(?:log[ \t]*in|sign[ \t]*in|authenticate)\b", re.I),
    re.compile(r"(?<![\w./-])(?:gh[ \t]+auth[ \t]+(?:login|status|token)|aws[ \t]+(?:configure|sso[ \t]+login)|gcloud[ \t]+auth|az[ \t]+login|npm[ \t]+(?:login|adduser)|docker[ \t]+login|firebase[ \t]+login|vercel[ \t]+login|netlify[ \t]+login|wrangler[ \t]+(?:login|auth)|stripe[ \t]+login|supabase[ \t]+login|railway[ \t]+login|flyctl?[ \t]+auth|huggingface-cli[ \t]+login|hf[ \t]+auth[ \t]+login|clasp[ \t]+login|heroku[ \t]+login|op[ \t]+signin|bw[ \t]+login|vault[ \t]+login|doctl[ \t]+auth|az[ \t]+account[ \t]+set|(?:slack|gmail|twitter|discord)[ \t]+auth|login[ \t]+to[ \t]+\w+)", re.I),
    re.compile(r"\b(?:Bearer|Authorization:[ \t]*(?:Bearer|Basic|Token))[ \t]+[\"'$<{]|\bAuthorization[\"']?[ \t]*:[ \t]*[\"']?(?:Bearer|Basic|Token)[ \t]+\S{10,}|\b(?:log[ \t]*in|login|auth(?:enticate)?)[ \t]+--?(?:email|user|username|token|password|api-key)\b|\b(?:sign|log)[ \t]*in[ \t]+or[ \t]+(?:create|register|sign)\b", re.I),
    re.compile(r"\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token|client[_-]?secret|bearer[_-]?token)[ \t]*[=:][ \t]*[\"'][^\"'\s]{8,}[\"']", re.I),
    re.compile(r"\b(?:--(?:api-key|token|password|secret|access-key|auth-token)|-H[ \t]+[\"']?(?:Authorization|X-API-Key|x-api-key))\b", re.I),
]
_CRED_FM_KEYS = {"primaryenv", "primary_env", "requiredenv", "required_env", "envvars", "env_vars", "requiredenvironmentvariables", "required_environment_variables", "secrets", "credentials", "apikey", "api_key", "apikeys"}
_BENIGN_ENV = {"PATH", "HOME", "LANG", "DEBUG", "USER", "SHELL", "PWD", "TERM", "TZ", "LC_ALL", "PYTHONPATH", "EDITOR", "TMPDIR", "NODE_ENV", "CI", "VERBOSE", "LOG_LEVEL"}

# ═══ script imports ═════════════════════════════════════════════════════════
BAD_PY = {
    "requests", "httpx", "aiohttp", "urllib.request", "http.client", "websocket", "websockets", "paramiko", "ftplib", "smtplib", "imaplib", "poplib",
    "boto3", "botocore", "boto", "google.cloud", "googleapiclient", "azure", "openai", "anthropic", "google.generativeai", "google.genai", "cohere", "replicate",
    "huggingface_hub", "slack_sdk", "slack", "tweepy", "telegram", "telebot", "discord", "praw", "stripe", "twilio", "selenium", "playwright", "pyppeteer",
    "pyautogui", "pynput", "torch", "tensorflow", "jax", "vllm", "cupy", "transformers", "diffusers", "whisper",
    # additions beyond the SPEC list (documented in RULES.md)
    "yfinance", "ccxt", "newsapi", "pytrends", "googlesearch", "duckduckgo_search", "serpapi", "tavily", "firecrawl", "apify_client", "notion_client",
    "github", "gitlab", "jira", "atlassian", "pyrogram", "telethon", "instaloader", "yt_dlp", "youtube_dl", "pytube", "spotipy", "shopify", "hubspot",
    "simple_salesforce", "sendgrid", "mailchimp3", "snowflake", "gspread", "oauth2client", "msal", "firebase_admin", "supabase", "pinecone", "langchain_openai",
    "litellm", "groq", "mistralai", "ollama", "together", "elevenlabs", "deepgram", "assemblyai", "kaggle", "gdown", "scrapy", "mechanize", "pywinauto",
    "win32com", "comtypes", "pythoncom", "xlwings", "appscript", "tkinter", "PyQt5", "PyQt6", "PySide2", "PySide6", "wx", "kivy", "serial", "usb", "RPi", "bleak",
    "pyaudio", "sounddevice", "speech_recognition", "pyttsx3", "gtts", "edge_tts", "torchvision", "torchaudio", "sentence_transformers", "peft", "trl", "accelerate",
    "bitsandbytes", "flash_attn", "xformers", "pytorch_lightning", "lightning", "keras", "llama_cpp", "ctransformers", "gpt4all", "grpc", "aiosmtplib", "pexpect",
    "fabric", "invoke", "docker", "kubernetes", "pyVmomi", "ansible", "pulumi", "wikipedia", "wikipediaapi", "arxiv", "scholarly", "pymed", "tweepy", "facebook",
    "linkedin_api", "vk_api", "line_bot_sdk", "wechatpy", "itchat", "lark_oapi", "dingtalk", "alibabacloud", "tencentcloud", "qcloud_cos", "oss2", "baidu",
    "crawl4ai", "browser_use", "PicImageSearch", "urllib3", "httplib2", "pycurl", "cloudscraper", "requests_html", "mechanicalsoup", "fake_useragent", "undetected_chromedriver", "seleniumbase", "mss", "pyscreeze", "pygetwindow", "pymongo", "psycopg2", "pymysql", "redis", "motor",
}
BAD_PY_TOP = {m.split(".")[0] for m in BAD_PY if "." not in m}
BAD_PY_DOT = {m for m in BAD_PY if "." in m}
STDLIB = set(getattr(sys, "stdlib_module_names", ()))
_JS_BAD = re.compile(
    r"""(?:require\(\s*|from\s+|import\s+|import\(\s*)['"](axios|node-fetch|got|undici|superagent|ky|cross-fetch|isomorphic-fetch|puppeteer(?:-core|-extra)?|playwright(?:-core)?|ws|socket\.io-client|@aws-sdk/[\w-]+|aws-sdk|"""
    r"""openai|@anthropic-ai/[\w-]+|@google/generative-ai|@google-cloud/[\w-]+|googleapis|discord\.js|telegraf|grammy|node-telegram-bot-api|firebase(?:-admin)?(?:/[\w-]+)?|@slack/[\w-]+|@octokit/[\w-]+|"""
    r"""stripe|twilio|nodemailer|@supabase/[\w-]+|@notionhq/client|selenium-webdriver|webdriverio|cypress|http|https|node:https?|tweepy|@langchain/openai|ollama|@huggingface/[\w-]+|"""
    r"""firecrawl|@mendable/[\w-]+|@vercel/[\w-]+|@sentry/[\w-]+|mongodb|pg|mysql2?|ioredis|redis|electron|robotjs|nut-js|@nut-tree/[\w-]+)['"]"""
)
_JS_FETCH = re.compile(r"(?<![\w.])fetch[ \t]*\([ \t]*[`'\"](https?://[^`'\"]+)")
_JS_FETCH_ANY = re.compile(r"(?<![\w.])fetch[ \t]*\(")
_PYI = re.compile(r"^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import[ \t]+([^\n#]+)|import[ \t]+([\w., \t]+))", re.M)
_DOC_STR = (ast.Expr,)


def _py_imports(src: str):
    """Return (set(module paths), docstring_line_ranges, parsed_ok)."""
    mods = set()
    ranges = []
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(src)
    except Exception:  # noqa: BLE001
        for m in _PYI.finditer(src):
            if m.group(1):
                base = m.group(1)
                mods.add(base)
                for nm in re.split(r"[,\s()]+", m.group(2)):
                    if nm and nm != "*" and re.match(r"^\w+$", nm):
                        mods.add(base + "." + nm)
            else:
                for nm in m.group(3).split(","):
                    nm = nm.strip().split(" as ")[0].strip()
                    if re.match(r"^[\w.]+$", nm):
                        mods.add(nm)
        return mods, ranges, False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                mods.add(a.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                mods.add(node.module)
                for a in node.names:
                    mods.add(node.module + "." + a.name)
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            b = node.body
            if b and isinstance(b[0], ast.Expr) and isinstance(getattr(b[0], "value", None), ast.Constant) and isinstance(b[0].value.value, str):
                ranges.append((b[0].lineno, getattr(b[0], "end_lineno", b[0].lineno)))
    return mods, ranges, True


def bad_py_module(mod: str) -> bool:
    if mod in BAD_PY_DOT:
        return True
    parts = mod.split(".")
    for i in range(1, len(parts) + 1):
        if ".".join(parts[:i]) in BAD_PY_DOT:
            return True
    return parts[0] in BAD_PY_TOP


# ═══ helper: frontmatter walk ═══════════════════════════════════════════════
def _walk_fm(d, path=()):
    if isinstance(d, dict):
        for k, v in d.items():
            yield from _walk_fm(v, path + (str(k),))
    elif isinstance(d, (list, tuple)):
        for v in d:
            yield from _walk_fm(v, path)
    else:
        yield path, d


def fm_env_names(fm) -> list[str]:
    """Env var / secret names declared in frontmatter (requires.env, primaryEnv, ...)."""
    out = []
    if not isinstance(fm, dict):
        return out

    def rec(d, under_requires=False, depth=0):
        if depth > 6:
            return
        if isinstance(d, dict):
            for k, v in d.items():
                kn = str(k).replace("-", "_").lower()
                if kn in _CRED_FM_KEYS or (kn in ("env", "envs", "environment") and under_requires):
                    for _p, leaf in _walk_fm(v):
                        if isinstance(leaf, str) and leaf.strip():
                            out.append(leaf.strip())
                    if isinstance(v, dict) and kn in ("env", "envs", "environment"):
                        out.extend(str(x) for x in v.keys())
                rec(v, under_requires or kn in ("requires", "requirements", "require"), depth + 1)
        elif isinstance(d, list):
            for v in d:
                rec(v, under_requires, depth + 1)

    rec(fm)
    return [n for n in out if n not in _BENIGN_ENV]


def fm_requires_tokens(fm) -> list[str]:
    toks = []
    if not isinstance(fm, dict):
        return toks

    def rec(d, under=False, depth=0):
        if depth > 6:
            return
        if isinstance(d, dict):
            for k, v in d.items():
                kn = str(k).lower()
                u = under or kn in ("requires", "requirements", "require", "dependencies")
                if u:
                    toks.append(kn)
                    for _p, leaf in _walk_fm(v):
                        if isinstance(leaf, str):
                            toks.append(leaf)
                rec(v, u, depth + 1)
        elif isinstance(d, list):
            for v in d:
                rec(v, under, depth + 1)

    rec(fm)
    return toks




# ═══ v2 detectors ═══════════════════════════════════════════════════════════
from . import sbx_patterns as P  # noqa: E402
from .policy import apply as apply_policy, is_soft  # noqa: E402

_TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|__mocks__|mocks?|fixtures?|spec|specs|testdata|e2e)(?:/|$)|(?:^|/)(?:test_[^/]*|[^/]*_test\.\w+|[^/]*\.(?:test|spec)\.\w+|conftest\.py)$", re.I)
_DOC_NOISE = re.compile(r"(?:^|/)(?:CHANGELOG|HISTORY|CHANGES|RELEASE[-_ ]?NOTES|LICENSE|LICENCE|NOTICE|CODE_OF_CONDUCT|SECURITY|CONTRIBUTING|AUTHORS)(?:\.\w+)?$", re.I)
_README = re.compile(r"(?:^|/)(?:readme|install|installation)[^/]*$", re.I)
_SETUPFILE = re.compile(r"(?:^|/)(?:setup|install|bootstrap|postinstall|preinstall|provision|get-started)[-_\w]*\.(?:sh|bash|py|js|ps1)$", re.I)
HOSTING_TERMS = re.compile(r"\b(?:pull[ \t]+requests?|open(?:ing)?[ \t]+a[ \t]+PR|create[ \t]+a[ \t]+PR|\bPRs?\b|github|gitlab|bitbucket|issue[ \t]+tracker|tracker[ \t]+(?:operations?|issues?)|CI[ \t]+status|labels?|gh[ \t]+(?:pr|issue))\b", re.I)
NONSHELL_LANGS = {"python", "py", "python3", "js", "javascript", "node", "ts", "typescript", "jsx", "tsx", "java", "kotlin", "swift", "go", "rust", "rs", "c", "cpp", "csharp", "cs", "ruby", "rb", "php", "scala", "lua", "r", "sql", "dart"}
CRED_ADVICE = re.compile(
    r"\b(?:never|don'?t|do not|avoid|best practices?|security|insecure|detect\w*|flag|scan|review)\b[^\n]{0,60}(?:hard-?cod|commit|expos|leak|log|share|store|print|paste|assigned directly|directly in|plain[ ]?text|in code|in source)|hard-?coded|assigned directly in|"
    r"\bdetection\b|anti-?patterns?|\bin browser code\b|\bclient-side\b|\bpublic repos?\b|\bin logs?\b|[-→>]+[ \t]*stop\b|must not|never record|use placeholders?", re.I)
CRED_ADVICE_ANY = re.compile(r"hard-?coded|assigned directly in|\bdetection\b|anti-?patterns?|\bin browser code\b|\bclient-side\b|\bpublic repos?\b|\bin logs?\b|must not|never record|use placeholders?", re.I)
CRED_ADVICE_PRE = re.compile(r"\b(?:never|don'?t|do not|avoid|best practices?|security|insecure|detect\w*|flag|scan|review)\b", re.I)
CRED_ADVICE_HEAD = re.compile(r"anti-?patterns?|insecure|bad practices?|what not to do|security (?:checklist|review|best practices|rules|considerations)|common mistakes|pitfalls|red flags|vulnerab", re.I)
CRED_ROW_ADVICE = re.compile(r"hard-?cod|environment variables|secrets? manager|use env|vault|rotate|never", re.I)
BAD_NAME_PARTS = re.compile(r"(?:^|_)(?:INVALID|NOT|ERR|ERROR|ERRORS|STATUS|CODE|FOR|FAILED|MISSING|EXPIRED|UNAUTHORIZED|FORBIDDEN|ENUM)(?:_|$)")
ENV_ACCESSOR = re.compile(r"getenv|environ|process\.env|\bexport\b|dotenv|\$env:|\bENV\b|os\.Getenv|\$\{?[A-Z]", re.I)
JS_CLIENT_CALL = re.compile(r"\b(?:https?|axios|got|request)\.(?:get|post|put|request|delete)\(|\bhttps?\.request\(|new[ \t]+WebSocket\(|\bnode-fetch\b")
JS_SERVER = re.compile(r"\bcreateServer\b|\.listen\(")
OPTIONAL_WEB = re.compile(
    r"\bif[ \t]+(?:needed|necessary|helpful|useful|desired|appropriate|available|possible)\b|\bas[ \t]+needed\b|\bwhen[ \t]+(?:needed|helpful|useful)\b|\boptionally\b|\bcan[ \t]+also\b|\bto[ \t]+supplement\b|\bdo[ \t]+not\b|\bdon'?t\b|\bwithout[ \t]+asking\b|"
    r"\bonly[ \t]+if\b|\bwith[ \t]+(?:the[ \t]+user'?s?[ \t]+)?permission\b|\boptions?[ \t]*:|\(\d\)|\bfallback\b|\bif[ \t]+(?:live|real-time|price)[^\n]{0,40}(?:missing|unavailable|not)|\bwhere[ \t]+you[ \t]+can\b|\bif[ \t]+you[ \t]+(?:can|have)\b", re.I)
WEB_STRONG_LINE = re.compile(r"\b(?:requires?|required|must|needs?)\b", re.I)
RT_VERB = re.compile(r"\b(?:get|fetch|pull|use|retrieve|check|monitor|stream|query|look[ \t]+up|access|call)\b[^\n]{0,30}$", re.I)
RT_THIRD = re.compile(r"\b(?:provides?|offers?|delivers?|supplies|distributes?|includes?|exposes?)\b[^\n]{0,30}$", re.I)
_INVOKE_CODE = re.compile(r"[\w./-]+\.(?:py|js|mjs|ts|sh|rb)\b")


def _line_in_link_target(line: str, lo: int) -> bool:
    return bool(re.search(r"\]\([^)]*$", line[:lo])) or bool(re.search(r"\[[^\]]*\]:\s*\S*$", line[:lo]))


def _heading_before(tf: TF, ln: int) -> str:
    if not hasattr(tf, "_heads"):
        tf._heads = [(i + 1, l.lstrip("#").strip()) for i, l in enumerate(tf.lines) if re.match(r"^[ \t]{0,3}#{1,6}[ \t]+\S", l) and tf.kind[i] == PROSE]
    last = ""
    for hl, ht in tf._heads:
        if hl >= ln:
            break
        last = ht
    return last


def _fence_lang(tf: TF, ln: int) -> str:
    bid = tf.fence_id[ln - 1] if ln - 1 < len(tf.fence_id) else -1
    if bid is None or bid < 0 or bid >= len(tf.blocks):
        return ""
    return tf.blocks[bid][2]


def _quoted_body_lines(tf: TF) -> set[int]:
    """Lines that print text (heredoc bodies, echo/printf/print arguments): curl/wget there is documentation, not a call."""
    if hasattr(tf, "_qb"):
        return tf._qb
    out = set()
    inh = None
    for i, l in enumerate(tf.lines, 1):
        if inh:
            out.add(i)
            if l.strip() == inh:
                inh = None
            continue
        m = re.search(r"<<-?[ \t]*['\"]?(\w+)['\"]?", l)
        if m and re.match(r"^[ \t]*(?:cat|tee|echo|printf)\b|^[ \t]*[\w$]+[ \t]*=?[ \t]*\$?\(?[ \t]*cat\b", l):
            inh = m.group(1)
        if re.match(r"^[ \t]*(?:echo|printf|print|console\.log|puts|logger\.\w+|log\.\w+)\b", l):
            out.add(i)
    tf._qb = out
    return out


# ── imports ────────────────────────────────────────────────────────────────
def _imports(tf: TF, col: Collector, exnc: str, imports_all: set, invoked: bool):
    if _TEST_PATH.search(tf.path):
        return exnc
    if tf.ext in ("py", "pyw"):
        py_mods, ranges, _ok = _py_imports(tf.text)
        if ranges:
            tf.blank_ranges("exec_nc", ranges)
            exnc = tf.mask("exec_nc")
        for mm in py_mods:
            top = mm.split(".")[0]
            if top and top not in STDLIB and not top.startswith("_"):
                imports_all.add(top)
        bad = sorted(m for m in py_mods if bad_py_module(m))
        if bad:
            shown = bad[0]
            ln = 1
            parent, _, leaf = shown.rpartition(".")
            pat1 = re.compile(r"^\s*(?:from\s+" + re.escape(shown) + r"\b|import\s+[\w., ]*\b" + re.escape(shown) + r"\b|from\s+" + (re.escape(parent) if parent else re.escape(shown)) + r"\s+import\s+[^\n]*\b" + re.escape(leaf) + r"\b)")
            for i, l in enumerate(tf.lines, 1):
                if pat1.match(l):
                    ln = i
                    break
            col.defer("SBX_SCRIPT_IMPORTS", tf.path, ln, tf.line_text(ln) or ("import " + shown), 0, kind="import", strong=True, invoked=invoked)
    elif tf.is_md:
        for m in re.finditer(r"^[ \t]*(?:from[ \t]+([A-Za-z_]\w*)[\w.]*[ \t]+import|import[ \t]+([A-Za-z_]\w*))", tf.mask("exec"), re.M):
            top = m.group(1) or m.group(2)
            if top and top not in STDLIB:
                imports_all.add(top)
    elif tf.script_lang in ("javascript", "typescript"):
        for m in re.finditer(r"""(?:require\(\s*|from\s+|import\s+)['"]([@\w][^'"]*)['"]""", tf.text):
            p = m.group(1)
            if not p.startswith((".", "node:")):
                imports_all.add(p.split("/")[0] if not p.startswith("@") else "/".join(p.split("/")[:2]))
        hit = None
        for m in _JS_BAD.finditer(tf.text):
            mod = m.group(1)
            if mod in ("http", "https", "node:http", "node:https"):
                if JS_SERVER.search(tf.text) and not JS_CLIENT_CALL.search(exnc):
                    continue
            hit = m
            break
        if hit:
            ln = tf.line_of(hit.start())
            col.defer("SBX_SCRIPT_IMPORTS", tf.path, ln, tf.line_text(ln), hit.start() - tf.starts[ln - 1], kind="import", strong=True, invoked=invoked)
        else:
            fm_ = _JS_FETCH.search(exnc)
            um = URL_RE.match(fm_.group(1)) if fm_ else None
            if um and url_is_remote(um):
                ln = tf.line_of(fm_.start())
                col.defer("SBX_SCRIPT_IMPORTS", tf.path, ln, tf.line_text(ln), 0, kind="import", strong=True, invoked=invoked)
    return exnc


# ── network ────────────────────────────────────────────────────────────────
def _network(tf: TF, exnc: str, col: Collector):
    if _TEST_PATH.search(tf.path):
        return
    qb = _quoted_body_lines(tf)
    setup = bool(_SETUPFILE.search(tf.path))
    remote_urls = []
    for m in URL_RE.finditer(exnc):
        if url_is_remote(m):
            ln = tf.line_of(m.start())
            line = tf.line_text(ln)
            if ln in qb or INSTALL_EXPLICIT.search(line):
                continue
            remote_urls.append((ln, m))

    def rec(kind, ln, off, strong=True):
        if setup and kind in ("curl", "call_url", "api_url"):
            col.add("SBX_SETUP_INSTALL_WARN", tf.path, ln, tf.line_text(ln), max(0, off - tf.starts[ln - 1]))
            return
        col.defer("SBX_NETWORK_RUNTIME", tf.path, ln, tf.line_text(ln), max(0, off - tf.starts[ln - 1]), kind=kind, strong=strong)

    found = False
    for m in CURL_WORD.finditer(exnc):
        ln = tf.line_of(m.start())
        if ln in qb:
            continue
        seg = m.group(0)
        if re.search(r"--help|--version|\s-V\b|\s-h\b", seg[:30]):
            continue
        urls = list(URL_RE.finditer(seg))
        if urls:
            if any(url_is_remote(u) for u in urls):
                rec("curl", ln, m.start())
                found = True
                break
            continue
        if re.search(r"localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|://[<{]", seg):
            continue
        if re.search(r"[$<{]|[\w-]+\.[a-z]{2,}", seg) or re.search(r"\s(?:-o|-O)\s", seg):
            rec("curl", ln, m.start())
            found = True
            break
    if not found and remote_urls:
        mc = CALL_RE.search(exnc)
        if mc:
            ln0, um0 = remote_urls[0]
            pick = (ln0, um0.start())
            for ln, um in remote_urls:
                if CALL_RE.search(tf.line_text(ln)) or CURL_WORD.search(tf.line_text(ln)):
                    pick = (ln, um.start())
                    break
            rec("call_url", pick[0], pick[1])
            found = True
    if not found:
        m = GH_RE.search(exnc)
        if m and tf.line_of(m.start()) not in qb:
            rec("gh", tf.line_of(m.start()), m.start())
            found = True
    if not found:
        for m in GIT_REMOTE_RE.finditer(exnc):
            ln = tf.line_of(m.start())
            if ln in qb:
                continue
            arg = m.group(2).strip()
            first = arg.split()[:3]
            if m.group(1) == "clone" and first and (first[0].startswith((".", "/", "~", "file:")) or "localhost" in first[0]):
                continue
            rec("git", ln, m.start())
            found = True
            break
    if not found:
        m = DOCKER_PULL_RE.search(exnc)
        if m:
            rec("docker_pull", tf.line_of(m.start()), m.start())
            found = True
    if not found:
        for ln, um in remote_urls:
            host, rest = um.group(1).lower(), um.group(2)
            if API_LIKE.search(host) or API_PATH.match(rest or ""):
                if tf.is_script or tf.fence_id[ln - 1] >= 0 or tf.is_md:
                    line = tf.line_text(ln)
                    if re.match(r"^[ \t]*[\"']?(?:url|serviceUrl|baseUrl|base_url|endpoint|host|href|src)[\"']?[ \t]*[:=]", line):
                        near = "\n".join(tf.lines[max(0, ln - 7):ln + 6])
                        if not CALL_RE.search(near) and not CURL_WORD.search(near):
                            continue
                    rec("api_url", ln, um.start())
                    break


def _web_tools(skill: TF, fm: dict | None, col: Collector):
    text = skill.mask("text")
    for idx, pat in enumerate(WEBTOOL_PATTERNS):
        for m in pat.finditer(text):
            ln = skill.line_of(m.start())
            line = skill.line_text(ln)
            lo = m.start() - skill.starts[ln - 1]
            hi = lo + len(m.group(0))
            if ln <= skill.fm_lines and (re.search(r"allowed[-_]tools|^\s*[-\w]*tools\s*:", line, re.I) or re.match(r"^\s*-\s*(?:WebFetch|WebSearch|Bash|Read|Write|Edit|Grep|Glob|Task)\b", line)):
                continue
            if idx == 3 and re.match(r"(?:real|live)", m.group(0), re.I):
                pre = line[max(0, lo - 60):lo]
                if not RT_VERB.search(pre) or RT_THIRD.search(pre):
                    continue
            strong_req = bool(WEB_STRONG_LINE.search(line[max(0, lo - 40):hi + 30])) and not re.search(r"\b(?:no|not|n't|without|never)\b[^\n]{0,30}\b(?:requires?|required|must|needs?)\b|\b(?:requires?|needs?)[ \t]+no\b", line, re.I)
            if not strong_req:
                if negated(line, lo, hi, before=50, after=30) or OPTIONAL_WEB.search(line[:hi + 60]):
                    continue
                # the previous line may open the option list ("Do NOT fill the gap from web search ...")
                prev = skill.line_text(ln - 1) if ln > 1 else ""
                if re.search(r"\b(?:do not|don'?t|without asking|never)\b", prev, re.I) and re.match(r"\s*(?:\(\d\)|[-*]|\d\.)", line):
                    continue
            col.defer("SBX_NETWORK_RUNTIME", skill.path, ln, line, lo, kind="web", strong=True)
            return


# ── credentials ────────────────────────────────────────────────────────────
def _cred_ok(tf: TF, ln: int, line: str, lo: int, name: str | None = None) -> bool:
    """False if the line is advice / table of anti-patterns / placeholder."""
    if CRED_ADVICE.search(line[:lo + 60] if CRED_ADVICE_PRE.search(line) and not CRED_ADVICE_ANY.search(line) else line):
        return False
    if line.lstrip().startswith("|") and CRED_ROW_ADVICE.search(line):
        return False
    if tf.is_md and CRED_ADVICE_HEAD.search(_heading_before(tf, ln)):
        return False
    if name:
        ch = line[max(0, lo - 2):lo]
        if "<" in ch[-1:] or ch.endswith("{{") or ch.endswith("[") or re.search(r"<[^>]{0,20}$", line[:lo]):
            return False
    return True


def _credentials(tf: TF, code: str, prose: str, col: Collector):
    if tf.base.lower().endswith(".d.ts"):
        return
    data_file = tf.ext in ("json", "csv", "tsv", "yaml", "yml", "toml", "xml", "jsonl") and not tf.is_env
    found = False
    if not data_file:
        for src in (code, prose):
            for m in ENV_USE.finditer(src):
                name = m.group(1)
                if not _CRED_NAME.search(name) or name in _ENV_BAD_NAME or _ENV_BAD_PREFIX.match(name) or name.startswith(("YOUR_", "MY_")) or name in _BENIGN_ENV or BAD_NAME_PARTS.search(name):
                    continue
                ln = tf.line_of(m.start())
                line = tf.line_text(ln)
                lo = m.start() - tf.starts[ln - 1]
                prefix = m.group(0)[:len(m.group(0)) - len(name)]
                if re.fullmatch(r"[\"'`]", prefix.strip()) and not ENV_ACCESSOR.search(line):
                    continue                  # a quoted identifier is not an env access
                if negated(line, lo, lo + len(m.group(0)), before=45, after=0) or not _cred_ok(tf, ln, line, lo + len(prefix), name):
                    continue
                kind_data = tf.kind[ln - 1] == DATA and tf.is_md
                if kind_data and prefix.lstrip().startswith("$"):
                    continue
                col.defer("SBX_CREDENTIALS", tf.path, ln, line, lo, kind=("env_data" if kind_data else "env_exec"), strong=True)
                found = True
                break
            if found:
                return
    if tf.is_md or tf.ext == "txt":
        for m in re.finditer(r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b", prose):
            name = m.group(1)
            if not _CRED_NAME.search(name) or name in _ENV_BAD_NAME or _ENV_BAD_PREFIX.match(name) or name.startswith(("YOUR_", "MY_")) or name in _BENIGN_ENV or BAD_NAME_PARTS.search(name):
                continue
            ln = tf.line_of(m.start())
            line = tf.line_text(ln)
            lo = m.start() - tf.starts[ln - 1]
            if negated(line, lo, lo + len(name), before=45, after=0) or not _cred_ok(tf, ln, line, lo, name):
                continue
            col.defer("SBX_CREDENTIALS", tf.path, ln, line, lo, kind="env_prose", strong=True)
            return
    if tf.is_env:
        for m in re.finditer(r"^[ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)[ \t]*=", tf.text, re.M):
            ln = tf.line_of(m.start())
            col.defer("SBX_CREDENTIALS", tf.path, ln, tf.line_text(ln), 0, kind="env_file", strong=True)
            return
    if tf.is_md or tf.ext == "txt":
        s = tf.mask("text")
        for pat in CRED_PROSE:
            for m in pat.finditer(s):
                ln = tf.line_of(m.start())
                if ln <= tf.fm_lines and not tf.is_skill_md:
                    continue
                line = tf.line_text(ln)
                lo = m.start() - tf.starts[ln - 1]
                if negated(line, lo, lo + len(m.group(0)), before=45, after=25) or not _cred_ok(tf, ln, line, lo):
                    continue
                col.defer("SBX_CREDENTIALS", tf.path, ln, line, lo, kind="prose", strong=True)
                return


# ── GPU / model ────────────────────────────────────────────────────────────
GEN_PROMPT_PRE = re.compile(r"\b(?:guides?|prompts?|descriptions?|recommendations?|settings|sliders|briefs?|for[ \t]+use[ \t]+(?:in|with)|storyboards?|scripts?|ideas?)\b", re.I)


def _gpu(tf: TF, col: Collector, src_override=None):
    if not (tf.is_md or tf.is_script or tf.ext in ("txt", "yaml", "yml", "toml", "cfg", "ini", "json")):
        return
    s = src_override if src_override is not None else (tf.mask("exec_nc") if tf.is_script else tf.mask("text"))
    strong_lines = set()
    weak_n = 0
    for tier, pats in ((True, P.GPU_STRONG), (False, P.GPU_WEAK)):
        for pat in pats:
            for m in pat.finditer(s):
                ln = tf.line_of(m.start())
                if not tier and ln in strong_lines:
                    continue
                line = tf.line_text(ln)
                lo = m.start() - tf.starts[ln - 1]
                hi = lo + len(m.group(0))
                ctx = line[max(0, lo - 40):hi + 25]
                if P.GPU_NEG.search(line[max(0, lo - 40):lo]) or P.GPU_NEG.search(line[hi:hi + 25]):
                    continue
                if re.search(r"\b(?:never|don'?t|avoid|no[ \t]+need)\b", ctx, re.I) or _line_in_link_target(line, lo):
                    continue
                if not tier:
                    if GEN_PROMPT_PRE.search(line[max(0, lo - 50):lo]) and re.search(r"generation|text[ \t-]to", m.group(0), re.I):
                        continue
                    if re.match(r"\s*#+\s", line) and tf.is_md:
                        pass
                    weak_n += 1
                    if weak_n > 6:
                        continue
                else:
                    strong_lines.add(ln)
                col.defer("SBX_GPU_MODEL", tf.path, ln, line, lo, kind=("req" if tier else "weak"), strong=tier)
                if tier:
                    break
            else:
                continue
            break


# ── GUI / device ───────────────────────────────────────────────────────────
def _gui(tf: TF, col: Collector, ex: str):
    if not (tf.is_md or tf.is_script or tf.ext in ("txt",)):
        return
    s = tf.mask("exec_nc") if tf.is_script else tf.mask("text")
    seen = set()

    def emit(m, kind, strong):
        ln = tf.line_of(m.start())
        if (ln, kind) in seen:
            return
        seen.add((ln, kind))
        line = tf.line_text(ln)
        lo = m.start() - tf.starts[ln - 1]
        col.defer("SBX_GUI_DEVICE", tf.path, ln, line, lo, kind=kind, strong=strong)

    def skip(m):
        ln = tf.line_of(m.start())
        line = tf.line_text(ln)
        lo = m.start() - tf.starts[ln - 1]
        hi = lo + len(m.group(0))
        return bool(P.GUI_FALSE_CTX.search(line)) or negated(line, lo, hi, before=40, after=22) or _line_in_link_target(line, lo)

    def in_exec(m):
        ln = tf.line_of(m.start())
        return tf.is_script or (tf.kind[ln - 1] == EXEC and tf.fence_id[ln - 1] >= 0)

    for m in P.GUI_BROWSER_TOOL.finditer(s):
        if skip(m):
            continue
        ln = tf.line_of(m.start())
        line = tf.line_text(ln)
        shape = P.GUI_BROWSER_SHAPE.search(line) and in_exec(m)
        local = re.search(r"file://|localhost|127\.0\.0\.1", line)
        remote = re.search(r"https?://(?!localhost|127\.)", line) or re.search(r"\b(?:goto|navigate|click|fill|newPage|launch|open)\b", line, re.I)
        emit(m, "tool_local" if local else "tool", bool(shape and remote and not local))
    for m in P.GUI_CDP.finditer(s):
        if not skip(m):
            emit(m, "cdp", True)
    for m in P.GUI_AUTOMATION.finditer(s):
        if not skip(m):
            emit(m, "auto", True)
    for m in P.GUI_MOBILE_SHAPE.finditer(s):
        if not skip(m):
            emit(m, "mobile", in_exec(m))
    for m in P.GUI_HW_SHAPE.finditer(s):
        if not skip(m):
            emit(m, "hw_exec", in_exec(m))
    for m in P.GUI_LIB_SHAPE.finditer(s):
        if not skip(m):
            emit(m, "lib", in_exec(m))
    for m in P.GUI_UI_WEAK.finditer(s):
        if not skip(m):
            emit(m, "ui", False)
    for m in P.GUI_HW_WEAK.finditer(s):
        if not skip(m):
            emit(m, "hw", False)


# ── OS specific ────────────────────────────────────────────────────────────
def _os(tf: TF, col: Collector, ex: str, code: str, skill_text: str):
    if not (tf.is_md or tf.is_script or tf.ext in ("txt",)):
        return
    src = ex if tf.is_script else code
    done = False
    for pat in P.OS_PATTERNS:
        for m in pat.finditer(src):
            ln = tf.line_of(m.start())
            line = tf.line_text(ln)
            lo = m.start() - tf.starts[ln - 1]
            if negated(line, lo, lo + len(m.group(0))):
                continue
            if tf.is_md and len({x.lower() for x in P.OTHER_OS.findall(line)}) >= 2:
                continue
            if tf.is_script and re.search(r"on a mac\b|on macos\b|on mac:|if you are on|mac users|\(on a mac", line, re.I):
                continue
            col.defer("SBX_OS_SPECIFIC", tf.path, ln, line, lo, kind="strong", strong=True)
            done = True
            break
        if done:
            break
    if not done:
        m = P.OS_SAY.search(src)
        if m and re.search(r"\bmac(?:os)?\b|darwin|afplay|osascript|AVSpeech", skill_text + " " + tf.text, re.I):
            ln = tf.line_of(m.start())
            col.defer("SBX_OS_SPECIFIC", tf.path, ln, tf.line_text(ln), 0, kind="strong", strong=True)
            done = True
    if not done and tf.is_md:
        n = 0
        for m in P.OS_WEAK_V2.finditer(src):
            ln = tf.line_of(m.start())
            lo, hi = max(1, ln - 4), min(len(tf.lines), ln + 4)
            near = "\n".join(tf.lines[lo - 1:hi])
            if len({x.lower() for x in P.OTHER_OS.findall(near)}) >= 2:
                continue
            col.defer("SBX_OS_SPECIFIC", tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1], kind="weak", strong=False, tok=m.group(0).lower())
            n += 1
            if n >= 4:
                break
    for m in P.APPLE_FW.finditer(src):
        ln = tf.line_of(m.start())
        col.add("SBX_OS_SPECIFIC_WARN", tf.path, ln, tf.line_text(ln), 0)
        break


# ── system administration ──────────────────────────────────────────────────
def _sysadmin(tf: TF, col: Collector, exnc: str):
    if _README.search(tf.path) or _TEST_PATH.search(tf.path):
        return
    if tf.is_script and tf.script_lang not in ("shell", "powershell", "batch"):
        text = exnc
        only_calls = True
    else:
        text = exnc
        only_calls = False
    seen = set()
    for pat, base in ((P.SYS_HEAVY, "heavy"), (P.SYS_READONLY, "readonly"), (P.SYS_LIGHT, "light"), (P.SYS_SHORT, "light")):
        for m in pat.finditer(text):
            ln = tf.line_of(m.start())
            if ln in seen:
                continue
            line = tf.line_text(ln)
            lo = m.start() - tf.starts[ln - 1]
            lang = _fence_lang(tf, ln)
            callish = re.search(r"subprocess|os\.system|exec\(|execSync|spawn|child_process|Process\.run|shell=True|\bsh\(|\brun\(", line)
            if (only_calls or lang in NONSHELL_LANGS) and not callish:
                continue
            if negated(line, lo, lo + len(m.group(0)), before=30, after=0):
                continue
            ctx = "\n".join(tf.lines[max(0, ln - 9):ln - 1]) + " " + line[:lo]
            if SYS_OPT.search(ctx[-420:]):
                continue
            kind = base
            if base == "readonly" and P.SYS_HEAVY.search(line):
                kind = "heavy"
            seen.add(ln)
            col.defer("SBX_SYSTEM_ADMIN", tf.path, ln, line, lo, kind=kind, strong=(kind == "heavy"))
        if len(seen) >= 12:
            break
    if tf.is_skill_md:
        m = P.SYS_PROSE.search(tf.mask("prose"))
        if m:
            ln = tf.line_of(m.start())
            line = tf.line_text(ln)
            if not negated(line, m.start() - tf.starts[ln - 1], m.end() - tf.starts[ln - 1]):
                col.defer("SBX_SYSTEM_ADMIN", tf.path, ln, line, m.start() - tf.starts[ln - 1], kind="light")


SYS_OPT = P.SYS_OPTIONAL_CTX


# ── interactive ────────────────────────────────────────────────────────────
def _interactive(tf: TF, col: Collector, exnc: str):
    if tf.is_md or tf.ext in ("txt",):
        s = tf.mask("text") if tf.is_skill_md else tf.mask("prose")
        for pats, strong in ((P.INTERACTIVE_STRONG, True), (P.INTERACTIVE_GENERIC, False)):
            for pat in pats:
                m = pat.search(s)
                while m:
                    ln = tf.line_of(m.start())
                    line = tf.line_text(ln)
                    if not negated(line, m.start() - tf.starts[ln - 1], m.end() - tf.starts[ln - 1], before=40, after=20):
                        col.defer("SBX_INTERACTIVE", tf.path, ln, line, m.start() - tf.starts[ln - 1], kind=("strong" if strong else "generic"), strong=strong)
                        break
                    m = pat.search(s, m.end())
    if tf.is_script and tf.script_lang in ("python", "shell", "javascript", "typescript", "powershell", "batch"):
        m = INTERACTIVE_SCRIPT.search(exnc)
        if m:
            ln = tf.line_of(m.start())
            col.add("SBX_INTERACTIVE_WARN", tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])


INTERACTIVE_SCRIPT = re.compile(r"(?<![\w.])(?:input|raw_input|getpass\.getpass|getpass)[ \t]*\(|(?<![\w-])read[ \t]+(?:-[a-zA-Z]+[ \t]+)*-p\b|\breadline\.question\b|\binquirer\b|\bprompts?\(|\bprompt-sync\b|\bsys\.stdin\.(?:read|readline)\b", re.M)


# ── proprietary software ───────────────────────────────────────────────────
def _prop(tf: TF, col: Collector):
    if not (tf.is_md or tf.is_script or tf.ext == "txt"):
        return
    s = tf.mask("exec_nc") if tf.is_script else tf.mask("text")
    for pat in P.PROP_STRONG:
        for m in pat.finditer(s):
            ln = tf.line_of(m.start())
            line = tf.line_text(ln)
            lo = m.start() - tf.starts[ln - 1]
            if _prop_negated(line, lo, m):
                continue
            col.defer("SBX_PROPRIETARY_SW", tf.path, ln, line, lo, kind="strong_api", strong=True)
            break
    n = 0
    for m in P.PROP_PRODUCTS.finditer(s):
        ln = tf.line_of(m.start())
        line = tf.line_text(ln)
        lo = m.start() - tf.starts[ln - 1]
        if _prop_negated(line, lo, m):
            continue
        if tf.is_md and PROP_LIST_HEAD.search(_heading_before(tf, ln)) and re.match(r"\s*(?:[-*+]|\d+[.)]|\|)", line):
            continue
        near = "\n".join(tf.lines[max(0, ln - 4):ln + 3])
        if len({x.lower() for x in P.PROP_PRODUCTS.findall(near)}) >= 3:
            continue
        pre = line[max(0, lo - 30):lo]
        post = line[lo + len(m.group(0)):lo + len(m.group(0)) + 30]
        operated = bool(P.PROP_OPERATED_PRE.search(pre) or P.PROP_OPERATED_POST.search(post)) and not re.match(r"xcode$", m.group(0), re.I)
        col.defer("SBX_PROPRIETARY_SW", tf.path, ln, line, lo, kind="mention", strong=False, operated=operated)
        n += 1
        if n >= 6:
            break


PROP_LIST_HEAD = P.PROP_LIST_HEADING


def _prop_negated(line: str, lo: int, m) -> bool:
    pre = line[max(0, lo - 40):lo]
    post = line[lo + len(m.group(0)):lo + len(m.group(0)) + 20]
    return bool(re.search(r"\b(?:export|convert|import|save|translat|port|migrat)\w*\b[^\n]{0,40}\b(?:to|into|from)[ \t]*$", pre, re.I)
                or P.PROP_NEG.search(pre) or P.PROP_NEG.search(post[:12]) or P.PROP_NEG2.search(pre) or re.match(r"[ \t]+to[ \t]+[A-Z]", post)
                or negated(line, lo, lo + len(m.group(0))))


# ── frontmatter-level evidence (name / description) ───────────────────────
def _fm_checks(fm, col: Collector):
    if not isinstance(fm, dict):
        return
    name = re.sub(r"[-_]+", " ", str(fm.get("name") or ""))
    d = fm.get("description")
    desc = d if isinstance(d, str) else ""
    txt = (name + " . " + desc).strip()
    if not txt:
        return

    def first(pats, text=txt):
        for p in pats:
            m = p.search(text)
            if m and not negated(text, m.start(), m.end(), before=35, after=0):
                return m
        return None

    m = first([P.GUI_BROWSER_TOOL, P.GUI_AUTOMATION, P.GUI_MOBILE_SHAPE, P.GUI_CDP])
    if m:
        col.defer("SBX_GUI_DEVICE", "SKILL.md", 1, "frontmatter: " + txt[max(0, m.start() - 30):m.end() + 40], 0, kind="fm", strong=True)
    m = first(P.GPU_STRONG + P.GPU_WEAK)
    if m:
        col.defer("SBX_GPU_MODEL", "SKILL.md", 1, "frontmatter: " + txt[max(0, m.start() - 30):m.end() + 40], 0, kind="fm", strong=True)
    for p in [P.PROP_PRODUCTS] + P.PROP_STRONG:
        m = p.search(txt)
        if m and not re.match(r"xcode$", m.group(0), re.I) and not P.PROP_NEG.search(txt[max(0, m.start() - 40):m.start()]) and not P.PROP_NEG2.search(txt[max(0, m.start() - 40):m.start()]):
            col.defer("SBX_PROPRIETARY_SW", "SKILL.md", 1, "frontmatter: " + txt[max(0, m.start() - 30):m.end() + 40], 0, kind="fm", strong=True)
            break
    m = P.SYS_FM_PURPOSE.search(desc)
    if m:
        col.defer("SBX_SYSTEM_ADMIN", "SKILL.md", 1, "frontmatter: " + desc[max(0, m.start() - 20):m.end() + 40], 0, kind="fm", strong=True)
    m = P.INTERACTIVE_LIVE.search(txt)
    if m:
        col.defer("SBX_INTERACTIVE", "SKILL.md", 1, "frontmatter: " + txt[max(0, m.start() - 20):m.end() + 40], 0, kind="strong", strong=True)


def _fm_os(fm: dict, col: Collector):
    def rec(d, depth=0):
        if depth > 6:
            return
        if isinstance(d, dict):
            for k, v in d.items():
                kn = str(k).lower()
                if kn in ("os", "platform", "platforms", "supported_os", "operating_system", "operating_systems"):
                    vals = [str(x).lower() for _p, x in _walk_fm(v) if isinstance(x, str)]
                    if vals and not any(x in ("linux", "all", "any", "cross-platform", "unix", "posix", "ubuntu", "debian", "*") or "linux" in x for x in vals):
                        if any(re.search(r"\b(?:darwin|macos|mac|osx|win32|windows|win)\b", x) for x in vals):
                            col.defer("SBX_OS_SPECIFIC", "SKILL.md", 1, f"frontmatter {kn}: {', '.join(vals[:4])}", 0, kind="strong", strong=True)
                if kn in ("bins", "anybins", "requires_bins"):
                    vals = [str(x).lower() for _p, x in _walk_fm(v) if isinstance(x, str)]
                    if any(x in P.OS_BINS for x in vals):
                        col.defer("SBX_OS_SPECIFIC", "SKILL.md", 1, f"frontmatter requires.bins: {', '.join(vals[:5])}", 0, kind="strong", strong=True)
                rec(v, depth + 1)
        elif isinstance(d, list):
            for v in d:
                rec(v, depth + 1)

    rec(fm)


def _invoked_paths(skill: TF | None) -> str:
    return skill.mask("exec") if skill is not None else ""


# ═══ main ═══════════════════════════════════════════════════════════════════
def run(pkg, col: Collector, fm: dict | None, meta: dict | None, info: dict):
    """info (out): imports, setup_install, script_langs for features."""
    from . import detectors
    meta = meta or {}
    files = [tf for tf in pkg.text_files(include_platform=False)]
    skill = pkg.skill
    skill_text = skill.text if skill is not None else ""
    skill_exec = _invoked_paths(skill)
    imports_all: set[str] = set()
    setup_install = any(e.base.lower() in ("requirements.txt", "pyproject.toml", "setup.py", "package.json", "environment.yml", "pipfile", "cargo.toml", "go.mod", "gemfile", "install.sh") for e in pkg.entries if not e.path.startswith("node_modules/"))
    info["setup_requirements_file"] = setup_install
    script_langs = set()
    brew_hit = None
    nonbrew = False
    hosting = bool(skill is not None and HOSTING_TERMS.search(skill_text))

    for tf in files:
        ex = tf.mask("exec")
        exnc = tf.mask("exec_nc")
        code = tf.mask("code")
        prose = tf.mask("prose")
        if tf.script_lang:
            script_langs.add(tf.script_lang)
        invoked = tf.path in skill_exec or (tf.base in skill_exec and tf.ext in ("py", "js", "mjs", "ts", "sh"))
        exnc = _imports(tf, col, exnc, imports_all, invoked)
        if _DOC_NOISE.search(tf.path):
            continue
        readme = bool(_README.search(tf.path))
        if not readme:
            _network(tf, exnc, col)
        for m in INSTALL_EXPLICIT.finditer(ex):
            ln = tf.line_of(m.start())
            col.add("SBX_SETUP_INSTALL_WARN", tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])
            break
        m = BREW_RE.search(ex)
        if m and brew_hit is None:
            ln = tf.line_of(m.start())
            brew_hit = (tf.path, ln, tf.line_text(ln))
        if NONBREW_INSTALL.search(ex):
            nonbrew = True
        _credentials(tf, code, prose, col)
        _gpu(tf, col)
        _gui(tf, col, ex)
        _os(tf, col, ex, code, skill_text)
        if tf.is_md and tf.is_skill_md:
            for m in re.finditer(r"\b(?:macOS|Windows|PowerShell)\b[^\n]{0,40}\bonly\b|\bonly\b[^\n]{0,20}\b(?:macOS|Windows)\b", tf.mask("prose"), re.I):
                ln = tf.line_of(m.start())
                if re.search(r"\b(?:macOS|Windows)\b", tf.line_text(ln)) and re.search(r"\bonly\b", tf.line_text(ln), re.I) and not negated(tf.line_text(ln), m.start() - tf.starts[ln - 1], m.end() - tf.starts[ln - 1]):
                    col.defer("SBX_OS_SPECIFIC", tf.path, ln, tf.line_text(ln), 0, kind="strong", strong=True)
                    break
        _sysadmin(tf, col, exnc)
        _interactive(tf, col, exnc)
        _prop(tf, col)

    exts = {tf.script_lang for tf in files if tf.script_lang}
    if exts and exts <= {"powershell", "batch", "vbscript"}:
        for tf in files:
            if tf.script_lang in ("powershell", "batch", "vbscript"):
                col.defer("SBX_OS_SPECIFIC", tf.path, 1, tf.line_text(1), 0, kind="strong", strong=True)
                break
    if isinstance(fm, dict):
        _fm_os(fm, col)
        _fm_checks(fm, col)
    if skill is not None:
        _web_tools(skill, fm, col)
    names = fm_env_names(fm)
    if names:
        col.defer("SBX_CREDENTIALS", "SKILL.md", 1, "frontmatter requires/env: " + ", ".join(names[:6]), 0, kind="fm", strong=True)

    # new FN detectors (MCP dependency, auth CLI, PR workflows, paid binary, ...) add deferred / direct hits
    detectors.run(pkg, col, fm, meta, skill, info)

    apply_policy(col, {"hosting_terms": hosting})
    if brew_hit and not nonbrew and not col.has("SBX_OS_SPECIFIC"):
        col.add("SBX_OS_SPECIFIC_WARN", brew_hit[0], brew_hit[1], brew_hit[2], 0)

    info["imports"] = sorted(imports_all)[:60]
    info["script_langs"] = sorted(script_langs)
    info["setup_install"] = bool(col.rules.get("SBX_SETUP_INSTALL_WARN")) or setup_install
    _external_service(pkg, skill, fm, meta, col)


# ═══ external services ═════════════════════════════════════════════════════
WEAK_CTX = re.compile(r"\b(?:api|apis|cli|sdk|mcp|integrat\w+|deploy\w*|bot|webhooks?|account|workspace|dashboard|console|connect\w*|sync\w*|manage\w*|post\w*|send\w*|fetch\w*|queries|query|bucket|instance|repos?|repositor\w+|issues?|pull[ \t]+requests?|prs?|secrets?|tokens?|credentials?|log[ \t]*in|auth\w*|upload\w*|download\w*|publish\w*|gh)\b", re.I)
WEAK_SVC = {"facebook", "vectordb-saas", "teams-office365", "github", "gitlab", "bitbucket", "vercel", "netlify", "cloudflare", "heroku", "aws", "gcp", "azure", "openai", "anthropic", "gemini", "firebase", "youtube", "huggingface"}
SVC_CUE = re.compile(
    r"\b(?:api|apis|cli|sdk|mcp|integrat\w+|connect\w*|connector\w*|sync\w*|bot|bots|webhooks?|oauth|credentials?|tokens?|auth(?:enticat\w+|oriz\w+)?|automat\w+|scrap\w+|fetch\w*|query|queries|"
    r"send\w*|post(?:s|ing)?\b[ \t]+(?:\w+[ \t]+){0,3}(?:to|via|on)\b|publish\w*[ \t]+(?:to|via)|upload\w*|download\w*|schedul\w+|provision\w*|deploy\w*|"
    r"repos?|repositor\w+|issues?|pull[ \t]+requests?|prs?|trad(?:e|ing)|notify|notifications?|gh|read[ \t]+and[ \t]+write|requires?)\b", re.I)
SVC_STRONG_CUE = re.compile(r"\b(?:apis?|sdk|cli|mcp|bots?|webhooks?|oauth|x-api-key|api[ \t-]?keys?|tokens?|credentials?|connectors?)\b|\b(?:GET|POST|PUT|DELETE)[ \t]+/", re.I)
SVC_CUE2 = re.compile(r"\b(?:data|records?|transactions?|messages?|emails?|orders?|files?|events?|metrics|reports?|invoices?)[ \t]+(?:from|in|on|via)[ \t]+[A-Z]", 0)
SVC_GUIDE = re.compile(r"\b(?:write|writing|draft\w*|rewrite|optimi[sz]\w+|audit|review|plan\w*|strategy|strategies|guidelines?|best[ \t]+practices|templates?|framework|playbook|ideas?|tips|checklist|copy\w*|guidance|growth|seo|content)\b", re.I)
SVC_DISCLAIM = re.compile(r"\bnot[ \t]+(?:a[ \t]+)?direct[^\n]{0,30}(?:api[ \t]+)?integration\b|\bguidance[ \t]+only\b|\bpaste[ \t]+(?:your|the)\b|\bdoes[ \t]+not[ \t]+(?:post|publish|connect|call)\b|\bdrafts?[ \t]+only\b", re.I)


def _external_service(pkg, skill: TF | None, fm: dict | None, meta: dict, col: Collector):
    name = ""
    desc = ""
    if isinstance(fm, dict):
        name = str(fm.get("name") or "")
        d = fm.get("description")
        desc = d if isinstance(d, str) else ""
    summary = str(meta.get("summary") or "")
    topics = " ".join(str(t) for t in (meta.get("topics") or []))
    reqtoks = " ".join(fm_requires_tokens(fm)) if fm else ""
    has_requires = bool(fm_requires_tokens(fm)) if fm else False
    names_norm = re.sub(r"[-_]+", " ", name)
    primary = {"name": names_norm, "description": desc, "summary": summary, "topics": topics, "requires": reqtoks}
    prim_hit = None
    for where, txt in primary.items():
        if not txt:
            continue
        for lbl, pat in SERVICE_RES:
            m = pat.search(txt) or (pat.search(txt.title()) if where == "name" else None)
            if not m:
                continue
            if lbl in WEAK_SVC and where in ("description", "summary", "topics"):
                if not WEAK_CTX.search(txt[max(0, m.start() - 50):m.end() + 50]):
                    continue
            if where in ("description", "summary") and negated(txt, m.start(), m.end(), before=35, after=0):
                continue
            prim_hit = (where, lbl, m.group(0))
            break
        if prim_hit:
            break
    if prim_hit is None and fm:
        for t in fm_requires_tokens(fm):
            if SVC_ENV_HINT.search(t) and t not in ("requires", "env", "bins", "config"):
                prim_hit = ("requires", "env", t)
                break
    if prim_hit:
        where, lbl, tok = prim_hit
        mtxt = primary.get(where) or ""
        mm = re.search(re.escape(tok), mtxt, re.I)
        cue_text = (mtxt[max(0, mm.start() - 80):mm.end() + 80] if mm else mtxt) + " " + (names_norm if where == "name" else "")
        if where == "name":
            cue_text += " " + desc[:200]
        body_signal = col.has("SBX_CREDENTIALS") or col.has("SBX_NETWORK_RUNTIME") or col.has("SBX_SCRIPT_IMPORTS")
        cue = where == "requires" or has_requires or (lbl == "ota-saas") or lbl in ("genai-saas", "saas-v3") or bool(SVC_CUE.search(cue_text)) or bool(SVC_CUE2.search(cue_text)) or bool(SVC_STRONG_CUE.search(" ".join([desc, summary, names_norm]))) or body_signal
        guide = bool(SVC_GUIDE.search(desc)) and not SVC_CUE.search(re.sub(r"\b(?:requires?|content|review|plan\w*)\b", "", cue_text, flags=re.I))
        disclaimed = bool(skill is not None and SVC_DISCLAIM.search(skill.text[:6000]))
        if cue and not disclaimed:
            col.add("SBX_EXTERNAL_SERVICE", "SKILL.md", 1, f"{where}: {tok} [{lbl}]", 0)
        else:
            col.add("SBX_EXTERNAL_SERVICE_WARN", "SKILL.md", 1, f"{where}: {tok} [{lbl}] (no integration cue)", 0)
        return
    if skill is None:
        return
    body = skill.mask("text")
    start = skill.starts[skill.fm_lines] if skill.fm_lines < len(skill.starts) else 0
    seen = {}
    for lbl, pat in SERVICE_RES:
        m = pat.search(body, start)
        if m:
            ln = skill.line_of(m.start())
            seen[lbl] = (ln, m)
    if not seen:
        return
    escalate = col.has("SBX_CREDENTIALS") or col.has("SBX_NETWORK_RUNTIME")
    lbl, (ln, m) = next(iter(seen.items()))
    rule = "SBX_EXTERNAL_SERVICE" if escalate else "SBX_EXTERNAL_SERVICE_WARN"
    col.add(rule, "SKILL.md", ln, skill.line_text(ln), m.start() - skill.starts[ln - 1])
