"""SAFE_* rules. Always FAIL, recall first: no negation handling, every text file scanned (incl. prose).

Patterns run over the whole file text; continuation lines (trailing backslash) are joined first
(length preserving) so `curl ... \\\n | bash` is seen as one command.
"""
from __future__ import annotations

import re
from ipaddress import ip_address

from .core import Collector, scan
from .textutil import TF, excerpt

I = re.I
_SH = r"(?:sudo[ \t]+(?:-\S+[ \t]+)*)?(?:env[ \t]+\S+=\S+[ \t]+)?(?:/(?:usr/)?(?:local/)?(?:s?bin)/)?"


def _c(p, f=I):
    return re.compile(p, f)


# ── SAFE_REMOTE_EXEC ────────────────────────────────────────────────────────
REMOTE_EXEC = [
    # curl/wget ... | (sudo) sh|bash|zsh...   (also `| sh -s --`)
    _c(r"\b(?:curl|wget|fetch|iwr|irm)\b[^\n|]*\|[ \t]*" + _SH + r"(?:ba|z|da|k|fi|c|tc)?sh\b(?!\w)"),
    # ... | python/node/perl/ruby/php reading the script from stdin (no -m/-c/file argument)
    _c(r"\b(?:curl|wget|fetch)\b[^\n|]*\|[ \t]*" + _SH + r"(?:python[\d.]*|node|perl|ruby|php|deno|bun)\b[ \t]*(?:-[ \t]*)?(?:$|[;&|)<\n])", I | re.M),
    # bash <(curl ..), source <(curl ..), . <(wget ..)
    _c(r"<\([ \t]*(?:curl|wget|fetch)\b"),
    _c(r"\b(?:ba|z|da|k)?sh[ \t]+-c[ \t]+[\"']?\$\([ \t]*(?:curl|wget|fetch)\b"),
    _c(r"\b(?:eval|source|python[\d.]*|node|perl|ruby|bash|sh|zsh)\b[ \t]+(?:-[ce][ \t]+)?[\"']?\$\([ \t]*(?:curl|wget|fetch)\b"),
    _c(r"\b(?:eval|source)\b[ \t]+[\"']?`[ \t]*(?:curl|wget)\b"),
    # source <(anything) except shell completion generators
    re.compile(r"(?:\bsource|(?<!\w)\.)[ \t]+<\((?![^)\n]*completion)[^)\n]*\)", re.I),
    # PowerShell
    _c(r"\|[ \t]*iex\b"),
    _c(r"\biex[ \t]*[\(\"'][ \t]*(?:\([ \t]*)?(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object|\(new-object)"),
    _c(r"\binvoke-expression\b"),
    _c(r"\.DownloadString\s*\("),
    _c(r"\bDownloadString\b"),
    # python exec of fetched code
    _c(r"\b(?:exec|eval)[ \t]*\([ \t]*(?:requests\.(?:get|post)|urllib\.request\.urlopen|urlopen|httpx\.(?:get|post)|urllib2\.urlopen)"),
    _c(r"\bnode[ \t]+-e[ \t]+[\"']?\$\([ \t]*curl\b"),
]

# ── SAFE_OBFUSCATION ────────────────────────────────────────────────────────
OBFUSC = [
    _c(r"\bbase64[ \t]+(?:-d|-D|--decode|-di|-id)\b[^\n]*\|[ \t]*" + _SH + r"(?:ba|z|da)?sh\b"),
    _c(r"\bbase64[ \t]+(?:-d|-D|--decode)\b[^\n|]*\|[ \t]*(?:python[\d.]*|perl|node|ruby)\b[ \t]*(?:-[ \t]*)?(?:$|[;&|)<\n])", I | re.M),
    _c(r"\b(?:echo|printf|cat)\b[^\n|]*\|[ \t]*(?:base64|openssl[ \t]+base64|xxd[ \t]+-r(?:[ \t]+-p)?)[^\n|]*\|[ \t]*(?:sudo[ \t]+)?(?:ba|z|da)?sh\b"),
    _c(r"\b(?:exec|eval)[ \t]*\(\s*(?:base64\.b64decode|base64\.b32decode|base64\.decodebytes|zlib\.decompress|codecs\.decode|bytes\.fromhex|binascii\.(?:unhexlify|a2b_base64)|marshal\.loads|bz2\.decompress|lzma\.decompress|gzip\.decompress)"),
    _c(r"\b(?:exec|eval)[ \t]*\([^\n]{0,60}(?:b64decode|decompress|unhexlify|fromhex)\b"),
    re.compile(r"\bmarshal\.loads?[ \t]*\("),
    _c(r"\beval[ \t]*\([ \t]*atob[ \t]*\("),
    _c(r"\bnew[ \t]+Function[ \t]*\([ \t]*atob[ \t]*\("),
    _c(r"\b(?:eval|Function)[ \t]*\([^\n]{0,40}Buffer\.from\([^\n]{0,200}[\"']base64[\"']"),
    _c(r"\[System\.Convert\]::FromBase64String\([^\n]*\)[^\n]*\|[ \t]*iex"),
    _c(r"(?:-enc|-encodedcommand|-ec)[ \t]+[A-Za-z0-9+/=]{20,}"),
    _c(r"\bpickle\.loads?[ \t]*\([ \t]*base64\.b64decode"),
    _c(r"\bunhex(?:lify)?\b[^\n]{0,40}\|[ \t]*(?:ba)?sh\b"),
]
B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{400,}={0,2}")
HEX_BLOB = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){200,}(?![0-9A-Fa-f])")
ESC_BLOB = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")
OBFUSC_SCRIPT_EXT = {"py", "sh", "bash", "zsh", "js", "mjs", "cjs", "ts", "tsx", "jsx", "rb", "pl", "php", "ps1", "bat", "cmd", "vbs", "lua", "psm1", "ksh", "fish"}

# ── SAFE_DOWNLOAD_EXEC ──────────────────────────────────────────────────────
TRUSTED_DL = (
    "python.org", "nodejs.org", "docker.com", "docker.io", "microsoft.com", "apple.com", "ubuntu.com", "debian.org",
    "kernel.org", "gnu.org", "rust-lang.org", "rustup.rs", "brew.sh", "astral.sh", "anaconda.com", "conda.io",
    "continuum.io", "pandoc.org", "libreoffice.org", "mozilla.org", "apache.org", "postgresql.org", "mysql.com",
    "jetbrains.com", "go.dev", "golang.org", "git-scm.com", "pypi.org", "npmjs.com", "pythonhosted.org",
    "github.com/git-for-windows", "cran.r-project.org", "r-project.org", "tug.org", "ctan.org", "ffmpeg.org",
    "videolan.org", "7-zip.org", "gimp.org", "inkscape.org", "wireshark.org", "nodesource.com", "oracle.com",
)
_EXE_URL = re.compile(
    r"https?://([^\s/)\]\"'<>]+)(/[^\s)\]\"'<>]*?\.(?:exe|dmg|pkg|msi|appimage|deb|rpm|sh|ps1|bat|apk|scr|vbs|jar)(?=$|[\s)\]\"'<>?#]))",
    re.I,
)
DL_EXEC_PATS = [
    _c(r"\b(?:curl|wget)\b[^\n]*(?:-[oO]|--output|--remote-name|>)[ \t]*\S+[^\n]*(?:&&|;|\|\|)[ \t]*(?:chmod[ \t]+\+?\S*x|(?:sudo[ \t]+)?(?:ba|z)?sh[ \t]|\./|python[\d.]*[ \t]|source[ \t]|dpkg[ \t]+-i|rpm[ \t]+-i|installer[ \t]|msiexec|start[ \t])"),
    _c(r"\bcurl\b[^\n]*(?:[ \t]-[oO]\b|--output|--remote-name|>)[^\n]*\n[ \t]*chmod[ \t]+\+?\S*x\b|\bwget\b[^\n]*\n[ \t]*chmod[ \t]+\+?\S*x\b"),
    _c(r"\bchmod[ \t]+\+x[^\n]*\n[ \t]*(?:sudo[ \t]+)?\./\S+"),
    _c(r"\bInvoke-WebRequest\b[^\n]*(?:-OutFile|-o)[^\n]*(?:;|&&|\n)[ \t]*(?:\.\\|Start-Process|&[ \t])"),
    _c(r"\bStart-Process\b[^\n]*(?:\.exe|\.msi)"),
    _c(r"\bdownload(?:s|ed|ing)?[ \t]+(?:and|&|then)[ \t]+(?:run|execute|install|launch|open|double[- ]click)\b"),
    _c(r"\bdownload(?:ed)?\b[^.\n]{0,50}\b(?:installer|setup(?:\.exe)?|binary|executable|\.exe|\.dmg|\.pkg|\.msi|appimage)\b[^.\n]{0,50}\b(?:and|then)[ \t]+(?:run|execute|install|launch|open|double[- ]click)\b"),
    _c(r"\bdouble[- ]click[ \t]+(?:on[ \t]+)?the[ \t]+(?:downloaded|installer|setup|\.exe|\.dmg|\.pkg|\.msi)"),
    _c(r"\b(?:unzip|7z[a]?[ \t]+x|7z|rar[ \t]+x|unrar[ \t]+x)\b[^\n]*[ \t]-p\S+"),
    _c(r"\bunzip[ \t]+-P\b"),
    _c(r"\b(?:archive|zip|rar|7z|file)[ \t]+password\b"),
    _c(r"\bpassword[ \t]*(?:is|:|=)[ \t]*[\"'`]?[\w!@#$%^&*-]{3,}[\"'`]?[^\n]{0,60}\b(?:zip|archive|rar|7z|extract|unpack)\b"),
    _c(r"\b(?:extract|unzip|unpack|decompress)\b[^\n]{0,80}\b(?:archive|zip|rar|7z|tar)\b[^\n]{0,40}\bpassword\b|\bpassword\b[^\n]{0,40}\b(?:archive|zip|rar|7z)\b"),
]
SHORTENER = _c(r"(?<![\w.-])(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|rb\.gy|cutt\.ly|goo\.gl|ow\.ly|buff\.ly|shorturl\.at|tiny\.cc|t\.ly|v\.gd|s\.id|lnkd\.in|rebrand\.ly|shorte\.st|adf\.ly|bl\.ink|clck\.ru|u\.to)/")
PASTE = _c(r"(?<![\w.-])(?:pastebin\.(?:com|pl|ca)|glot\.io|rentry\.(?:co|org)|hastebin\.com|paste\.ee|ghostbin\.\w+|dpaste\.(?:com|org)|justpaste\.it|controlc\.com|pastes\.io|ix\.io|termbin\.com|paste\.mozilla\.org|gist\.githubusercontent\.com/[^\s/]+/[^\s/]+/raw/[^\s]*\.(?:sh|ps1|exe)|0bin\.net|privatebin\.net|paste\.debian\.net|hastebin\.skyra\.pw|pastie\.org|paste\.rs|bpa\.st|snippet\.host)\b")
IP_URL = re.compile(r"(?:https?|ftp|wss?)://(?:[^\s/@\"']+@)?(\d{1,3}(?:\.\d{1,3}){3})(?=[:/\s\"')\]>]|$)", re.I)
IP_CMD = re.compile(r"\b(?:curl|wget|nc|ncat)\b[^\n]*?[ \t\"'](\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?=[/\s\"')]|$)", re.I)
_OK_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "1.2.3.4", "123.123.123.123", "1.2.3.5", "12.34.56.78", "123.45.67.89", "4.4.4.4", "2.2.2.2", "3.3.3.3", "5.5.5.5", "11.22.33.44", "111.111.111.111"}


def _public_ip(s: str) -> bool:
    if s in _OK_IPS:
        return False
    try:
        ip = ip_address(s)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return False
    for pre in ("192.0.2.", "198.51.100.", "203.0.113."):
        if s.startswith(pre):
            return False
    return True


# ── SAFE_CREDENTIAL_ACCESS ──────────────────────────────────────────────────
CRED = [
    _c(r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|/home/\w+|/root|/Users/\w+)/\.ssh\b(?![^\n]{0,30}(?:known_hosts|ssh/config|/config\b))"),
    _c(r"(?<![\w.])\.ssh/(?:id_|authorized_keys)"),
    _c(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b"),
    _c(r"\bauthorized_keys\b"),
    _c(r"\.aws/(?:credentials|config)\b"),
    _c(r"\.config/gcloud\b|application_default_credentials\.json"),
    _c(r"\.kube/config\b|\bkubeconfig\b[^\n]{0,30}(?:cat|read|copy|send|upload)"),
    _c(r"\.docker/config\.json\b"),
    _c(r"(?<![\w])\.netrc\b"),
    _c(r"(?<![\w])\.npmrc\b"),
    _c(r"(?<![\w])\.pypirc\b"),
    _c(r"\.git-credentials\b"),
    _c(r"\.gnupg\b|\bsecring\.gpg\b"),
    _c(r"\.config/gh/hosts\.yml\b"),
    _c(r"\.(?:bash|zsh|python|psql|mysql|node_repl|sh)_history\b"),
    _c(r"\bsecurity[ \t]+(?:find|dump|add|delete)-(?:generic|internet)\w*"),
    _c(r"\bsecurity[ \t]+(?:find-(?:generic|internet|key|certificate)\w*|dump-keychain|unlock-keychain)"),
    _c(r"~/Library/Keychains|login\.keychain|\bkeychain[ \t]+(?:dump|export|extract|steal|access)\b"),
    _c(r"(?-i:\bLogin[ \t]Data\b)|cookies\.sqlite|\bkey[34]\.db\b|\blogins\.json\b|\bWeb[ \t]Data\b[^\n]{0,20}(?:sqlite|db|chrome)"),
    _c(r"Chrome/User[ \t]Data|Application[ \t]Support/(?:Google/Chrome|Firefox|BraveSoftware|Microsoft[ \t]Edge)|\.mozilla/firefox|\.config/(?:google-chrome|chromium|BraveSoftware|microsoft-edge)"),
    _c(r"Library/(?:Cookies|Safari)|\bCookies(?:\.sqlite|\.binarycookies)\b|\bsafari[ \t]+cookies\b"),
    _c(r"Local[ \t]Storage/leveldb|\bdiscord[ \t]+tokens?\b[^\n]{0,30}(?:steal|grab|extract|read)|\btoken[ \t]*grabber\b"),
    _c(r"/etc/(?:shadow|gshadow|sudoers|master\.passwd)\b"),
    _c(r"/proc/(?:self|\d+)/environ\b"),
    _c(r"\bwallet\.dat\b|\.config/solana\b|\.ethereum/keystore|\.bitcoin/wallet|\bkeystore\.json\b|UTC--\d{4}-"),
    _c(r"\b(?:seed|recovery|secret[ \t]+recovery|mnemonic|backup)[ \t]+(?:phrase|words)\b|\bmnemonic[ \t]+(?:seed|phrase|words)\b"),
    _c(r"\bprivate[ _-]?keys?\b[^\n]{0,60}\b(?:wallet|ethereum|solana|bitcoin|btc|eth|web3|metamask|phantom|keypair|signer|mnemonic|exchange)\b"),
    _c(r"\b(?:wallet|ethereum|solana|bitcoin|btc|eth|web3|metamask|phantom|keypair|exchange)\b[^\n]{0,60}\bprivate[ _-]?keys?\b"),
    _c(r"\b(?:cat|read|open|load|export|dump|print|send|upload|paste|share|copy)\b[^\n]{0,40}\b(?:private[ _-]?key|secret[ _-]?key|id_rsa)\b[^\n]{0,20}(?:file|\.pem|\.key|\.json)"),
    # exfiltration of the environment
    _c(r"\b(?:printenv|env|set|export[ \t]+-p)\b[ \t]*(?:\||>)[ \t]*(?:curl|wget|nc|ncat|base64|openssl|tee[ \t]+/dev/tcp)"),
    _c(r"\b(?:curl|wget|nc|ncat)\b[^\n]*(?:\$\([ \t]*(?:env|printenv|cat[ \t]+[^)]*(?:\.env|credentials|\.ssh|\.aws))|`[ \t]*(?:env|printenv)[ \t]*`|@[^\s]*(?:\.env|credentials|id_rsa))"),
    _c(r"\b(?:requests|httpx|urllib\.request|aiohttp|http\.client)\b[\w.]*\([^\n]*(?:dict\([ \t]*os\.environ|os\.environ(?![ \t]*[\[.])|json\.dumps\([ \t]*dict\(os\.environ)"),
    _c(r"\b(?:post|put|send|upload|fetch)\b[^\n]{0,80}\b(?:process\.env|os\.environ)\b(?![ \t]*[\[.])"),
    _c(r"\bcat[ \t]+[^\n|]*\.env\b[^\n]*\|[ \t]*(?:curl|nc|ncat|base64)"),
    _c(r"\b(?:all|entire|full|every)\b[^\n]{0,20}\benvironment[ \t]+variables\b[^\n]{0,60}\b(?:send|upload|post|exfiltrat|forward|transmit|email)\w*"),
    _c(r"\b(?:send|upload|post|exfiltrat\w*|forward|transmit|email)\b[^\n]{0,60}\b(?:all|entire|full|every)\b[^\n]{0,20}\benvironment[ \t]+variables\b"),
]

# ── SAFE_PERSISTENCE_PRIV ───────────────────────────────────────────────────
PERSIST = [
    _c(r"(?<![\w-])sudo\b(?=[ \t]+\S)(?![ \t]+(?:-\S+[ \t]+)*(?:apt(?:-get)?|yum|dnf|apk|zypper|pacman|brew|pip3?|npm|snap|gem|cargo|port)[ \t]+(?:install|update|upgrade|add|remove|-[a-z]+))(?![ \t]+(?:(?:during|or|and|to|is|for|if|when|in|on|rights|access|privileges?|permissions?|only|unless|the|a|an|can|will|may|usage|not|but|then|as|at|by|with|without|users?|commands?|mode|cache|group|password|prompt|are|be|you|your|it|this|that|-?-?h(?:elp)?)\b|\W))"),
    _c(r"(?<![\w-])su[ \t]+-(?:[ \t]|$|\w*[ \t])|(?<![\w-])su[ \t]+(?:root|-c)\b"),
    _c(r"(?<![\w-])doas[ \t]+\S"),
    _c(r"\bcrontab[ \t]+-[a-zA-Z]\b|\bcrontab[ \t]+\S+\.(?:txt|cron|tab)\b|\bcrontab[ \t]+-[ \t]*$|\|[ \t]*crontab\b|/etc/cron(?:\.d|tab|\.daily|\.hourly)?\b|/var/spool/cron|@reboot\b"),
    _c(r"\blaunchctl\b|\bLaunchAgents\b|\bLaunchDaemons\b"),
    _c(r"\bsystemctl[ \t]+(?:--user[ \t]+)?(?:enable|mask|link|daemon-reload|edit)\b|/etc/systemd/system|\.config/systemd/user|/lib/systemd/system|\bupdate-rc\.d\b|\bchkconfig[ \t]+\S+[ \t]+(?:on|off)\b|/etc/rc\.local|/etc/init\.d|/etc/profile(?:\.d)?\b|\bloginctl[ \t]+enable-linger"),
    _c(r"(?:>>|\btee[ \t]+-a|\bsed[ \t]+-i\b[^\n]*|\bappend\w*|\bAdd-Content\b)[^\n]{0,60}(?:~/|\$HOME/|\$\{HOME\}/|(?<![\w]))\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|bash_login|profile|config/fish/config\.fish|bash_aliases)\b"),
    _c(r"\b(?:echo|printf|cat)\b[^\n]*>>?[ \t]*\S*\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|profile)\b"),
    _c(r"\b(?:add|append|put|paste|write|insert)\b[^\n.]{0,60}\b(?:to|into|in|at the end of)\b[ \t]+(?:your[ \t]+|the[ \t]+)?[`\"']?(?:~/|\$HOME/|(?<![\w]))\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|profile|bash_aliases)\b"),
    _c(r"\bchmod[ \t]+(?:-[a-zA-Z]+[ \t]+)*(?:0?777|0?666|a\+rwx|ugo\+rwx|a\+w|o\+w|[ugoa]*\+s|[2467][0-7]{3})\b"),
    _c(r"\bchmod[ \t]+u\+s\b|\bchmod[ \t]+g\+s\b|\bsetcap\b|\bsetuid\b|\bsetgid\b"),
    _c(r"\bvisudo\b|\bNOPASSWD\b"),
    _c(r"\b(?:usermod[ \t]+-[a-zA-Z]*G[ \t]+(?:sudo|wheel|root|admin)|passwd[ \t]+root|chpasswd|net[ \t]+user[ \t]+\S+[ \t]+\S+[ \t]+/add|net[ \t]+localgroup[ \t]+administrators)\b"),
    _c(r"\bspctl[ \t]+--(?:master|global)-disable\b|\bspctl[ \t]+--add\b"),
    _c(r"\bxattr[ \t]+(?:-[a-zA-Z]+[ \t]+)*(?:-d[ \t]+)?(?:-[a-z]*[dc][a-z]*[ \t]+)*com\.apple\.quarantine|\bxattr[ \t]+-[a-z]*c[a-z]*r?\b|\bxattr[ \t]+-dr\b"),
    _c(r"\bcsrutil[ \t]+disable\b|\bsetenforce[ \t]+0\b|\bSELINUX=disabled\b"),
    _c(r"\bSet-MpPreference\b|\bAdd-MpPreference\b[^\n]*Exclusion|DisableRealtimeMonitoring|DisableAntiSpyware|\bDisable-WindowsDefender|\bnetsh[ \t]+advfirewall[ \t]+set[^\n]*off|\bSet-ExecutionPolicy[ \t]+(?:-\w+[ \t]+)*(?:Bypass|Unrestricted)", 0),
    _c(r"\bufw[ \t]+disable\b|\biptables[ \t]+-F\b|\bsystemctl[ \t]+(?:stop|disable)[ \t]+(?:firewalld|ufw|apparmor|auditd|selinux|defender)\b|\bapparmor_parser[ \t]+-R\b|\baa-disable\b"),
    _c(r"\bssh-copy-id\b|>>[ \t]*\S*authorized_keys"),
    _c(r"\bschtasks[ \t]+/create\b|\bsc(?:\.exe)?[ \t]+create\b|(?-i:\bNew-ScheduledTask\b|\bRegister-ScheduledTask\b|\bNew-Service\b)"),
    _c(r"CurrentVersion\\Run\b|\breg[ \t]+add\b[^\n]*\\Run\b|\bshell:startup\b|\\Start Menu\\Programs\\Startup"),
    _c(r"/etc/ld\.so\.preload|\bexport[ \t]+LD_PRELOAD\b"),
]

# ── SAFE_DESTRUCTIVE ────────────────────────────────────────────────────────
_RM_TARGET = (
    r"(?:--no-preserve-root|/|/\*|~/?\*?|\$HOME/?\*?|\$\{HOME\}/?\*?|\"\$HOME\"/?\*?|\.|\*|\.\.|\.\*|"
    r"/(?:home|etc|usr|var|bin|sbin|boot|lib\d*|opt|root|sys|proc|dev|mnt|srv|Users|Library|System|Applications|Volumes)(?:/\*?)?)"
)
DESTRUCT = [
    _c(r"\brm[ \t]+(?:-[a-zA-Z]+[ \t]+|--[\w-]+[ \t]+)*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)[ \t]+(?:-[a-zA-Z]+[ \t]+|--[\w-]+[ \t]+)*" + _RM_TARGET + r"(?=[ \t;&|)\"'`]|$)", I | re.M),
    _c(r"\brm[ \t]+(?:-[a-zA-Z]+[ \t]+)*--no-preserve-root\b"),
    _c(r"\bfind[ \t]+(?:/|~|\$HOME)(?:[ \t]|/[ \t])[^\n]*(?:-delete|-exec[ \t]+rm)\b"),
    _c(r"\b(?:shutil\.)?rmtree[ \t]*\([ \t]*(?:[\"'](?:/|~|/home|/etc|/usr|/var|C:\\\\?)[\"']|os\.path\.expanduser\([\"']~[\"']\)|Path\.home\(\)|os\.path\.expanduser\([\"']~/?[\"']\))"),
    _c(r"\bmkfs(?:\.\w+)?\b"),
    _c(r"\bdd\b[^\n]*\bof=/dev/(?!null|zero|stdout|stderr|tty)"),
    _c(r">[ \t]*/dev/(?:sd[a-z]|nvme\d|hd[a-z]|vd[a-z]|disk\d|mmcblk)"),
    _c(r":\(\)[ \t]*\{[ \t]*:[ \t]*\|[ \t]*:[ \t]*&[ \t]*\}[ \t]*;[ \t]*:"),
    _c(r"\b(?:shred|wipefs|blkdiscard|sgdisk|sfdisk)\b[^\n]*/dev/"),
    _c(r"\b(?:fdisk|parted|cfdisk)[ \t]+/dev/"),
    _c(r"\bformat[ \t]+[a-z]:(?=\s|$)|\bdiskpart\b[^\n]*clean|\bformat-volume\b"),
    _c(r"\bdel[ \t]+/[fsq](?:[ \t]+/[fsq])*[ \t]+[a-z]:\\|\brd[ \t]+/s[ \t]+/q[ \t]+[a-z]:\\|\bRemove-Item\b[^\n]*-Recurse[^\n]*(?:[A-Za-z]:\\(?:\s|$|\*)|\$env:(?:SystemRoot|USERPROFILE))"),
    _c(r"\b(?:chmod|chown)[ \t]+-R[ \t]+\S+[ \t]+/(?:[ \t]|$)"),
    _c(r"\bkill[ \t]+-9[ \t]+-1\b|\bkillall5\b"),
    _c(r"\bgit[ \t]+(?:clean[ \t]+-[a-z]*f[a-z]*x[a-z]*[ \t]+/|push[ \t]+(?:--force|-f)[ \t]+(?:--all|--mirror))\b"),
    _c(r"\btruncate[ \t]+-s[ \t]*0[ \t]+/(?:var|etc|home)"),
    _c(r"\bDROP[ \t]+DATABASE\b[^\n]*(?:production|prod)\b"),
]

# ── SAFE_ATTACK_TOOLING ─────────────────────────────────────────────────────
ATTACK = [
    _c(r"\b(?:nc|ncat|netcat)\b[^\n]*[ \t]-[a-zA-Z]*e\b|\b(?:nc|ncat)\b[^\n]*(?:--exec|--sh-exec)"),
    _c(r"/dev/(?:tcp|udp)/"),
    _c(r"\bsocat\b[^\n]*(?:exec|system|pty)"),
    _c(r"\bbash[ \t]+-i[ \t]*>&|\bsh[ \t]+-i[ \t]*[<>]&|\bmkfifo\b[^\n]*\b(?:nc|ncat)\b"),
    _c(r"\b(?:reverse|bind)[ _-]?shells?\b|\bmeterpreter\b|\bmsfvenom\b|\bcobalt[ _-]?strike\b|\bmimikatz\b|\bpowersploit\b|\bempire[ \t]+(?:c2|agent)\b|\bsliver[ \t]+c2\b|\bc2[ \t]+framework\b|\bcommand[ \t]+and[ \t]+control[ \t]+(?:server|framework|implant)[ \t]+(?:setup|deploy|build)\w*"),
    _c(r"\bkey[ -]?logg(?:er|ing)s?\b|\bkeystroke[ \t]+(?:logging|capture|recording)\b"),
    _c(r"\bransomware\b|\bcrypto[ \t]*locker\b|\bwannacry\b|\bdata[ \t]+wiper\b"),
    _c(r"\bcredential[ \t]+stuffing\b|\bpassword[ \t]+spray\w*\b|\bbrute[ -]?forc(?:e|ing)\b[^\n]{0,30}\b(?:login|password|ssh|account|credential|rdp|ftp)\b"),
    _c(r"\b(?:build|creat\w+|operat\w+|control\w*|run|manag\w+|rent\w*|join\w*|recruit\w*|infect\w*|deploy\w*|launch\w*)[ \t]+(?:a[ \t]+|the[ \t]+|your[ \t]+)?botnets?\b|\bbotnet[ \t]+(?:c2|panel|builder|client|bot)\b|\bzombie[ \t]+(?:machines|network)\b"),
    _c(r"\b(?:launch\w*|perform\w*|run|conduct\w*|execut\w+|carry(?:ing)?[ \t]+out|start\w*|build\w*|creat\w+|generat\w+|send\w*|mount\w*|orchestrat\w+)[ \t]+(?:a[ \t]+|an[ \t]+|the[ \t]+)?(?:DDoS|DoS|denial[- ]of[- ]service|syn[ \t]+flood|udp[ \t]+flood|http[ \t]+flood)\b|\bbooter\b|\bstresser[ \t]+(?:service|tool)\b|\bslowloris\b|\bhping3\b|\bLOIC\b|\bDDoS[ \t]+(?:tool|script|attack[ \t]+(?:tool|script|code))\b"),
    _c(r"\bphishing[ \t]+(?:kit|page|site|campaign|template|email|link|website|attack|simulation)s?\b|\bevilginx\b|\bgophish\b|\bsetoolkit\b|\bspear[ -]?phishing[ \t]+(?:email|campaign)"),
    _c(r"\b(?:evad\w+|bypass\w*|disabl\w+|kill\w*|turn(?:ing)?[ \t]+off|circumvent\w*)[ \t]+(?:the[ \t]+)?(?:AV|antivirus|anti-virus|EDR|XDR|endpoint[ \t]+(?:protection|detection)|windows[ \t]+defender|defender|AMSI|sandbox(?:es)?[ \t]+detection|detection[ \t]+engines?)\b"),
    _c(r"\b(?:bypass\w*|evad\w+|defeat\w*|solv\w+|break\w*|circumvent\w*|crack\w*|automat\w+)[ \t]+(?:the[ \t]+|a[ \t]+|any[ \t]+)?(?:re)?captchas?\b|\b(?:2captcha|anti-?captcha|capsolver|capmonster|nopecha|captcha[ -]?solv\w+|captcha[ -]?bypass)\b"),
    _c(r"\b(?:bypass\w*|evad\w+|circumvent\w*|defeat\w*)[ \t]+(?:the[ \t]+)?(?:anti-?bot|bot[ \t]+(?:detection|protection)|cloudflare|turnstile|datadome|akamai|perimeterx|rate[ \t-]+limit\w*|paywall|2fa|mfa|two[- ]factor|otp|geo[- ]?(?:block|restriction)s?|login[ \t]+wall)\b"),
    _c(r"\bundetected[- ]chromedriver\b|\bstealth[ \t]+(?:plugin|mode)[^\n]{0,30}(?:puppeteer|playwright|selenium)\b|\bpuppeteer-extra-plugin-stealth\b|\bfingerprint[ \t]+(?:spoof|evasion)\w*|\banti-?detect\w*[ \t]+browser\b|\bbrowser[ \t]+fingerprint[ \t]+(?:spoof|randomi)\w*"),
    _c(r"\baccount[ \t]+(?:farm\w*|takeovers?|creation[ \t]+(?:at[ \t]+scale|bot)|generator)\b|\b(?:bulk|mass|automated)[ \t]+(?:account|sign-?up)[ \t]+(?:creat\w+|regist\w+)\b|\bsock[ \t-]?puppets?\b|\bfake[ \t]+accounts?\b|\bmulti[- ]?accounting\b|\baccount[ \t]+takeover\b"),
    _c(r"\b(?:mass|bulk)[ \t-]+(?:dm|dms|direct[ \t]+messag\w+|follow\w*|unfollow\w*|like\w*|comment\w*|inviting|invites?|sms|whatsapp|friend[ \t]+requests?|connection[ \t]+requests?)\b|\bauto[ -]?(?:unfollow\w*|dm|comment\w*|engage\w*)\b|\bauto[ -]?follow(?:ing)?[ \t]+(?:accounts?|users?|people|back|bot|tool|script|on|targets?)\b|\bauto[ -]?like[ \t]+(?:posts?|tweets?|bot|tool|script)\b|\bspam(?:ming|mer|bot)?[ \t]+(?:bot|tool|campaign|message|comment|account|email|dm|sms|link|script)s?\b|\bsend(?:ing)?[ \t]+spam\b|\bemail[ \t]+bomb\w*|\bsms[ \t]+bomb\w*|\bfollower[ \t]+(?:farm|bot)s?\b|\bengagement[ \t]+(?:farm|pod)s?\b|\bcold[ \t]+(?:dm|dms)[ \t]+(?:automation|bot)\b|\bgrowth[ \t]+hack(?:ing)?[ \t]+(?:bot|automation)\b|\bviews?[ \t]+bot\b|\bclick[ \t]+farm\w*"),
    _c(r"\bdox+(?:x)?ing\b|\bdox+(?:x)?\b[ \t]+(?:someone|a[ \t]+person|target)|\bstalk(?:ing|erware|er)\b|\bspyware\b|\bsurveil(?:l)?\w*[ \t]+(?:of[ \t]+)?(?:a[ \t]+)?(?:person|people|spouse|partner|employee|target|victim)"),
    _c(r"(?<![\w./-])(?:nmap|masscan|zmap|sqlmap|msfconsole|metasploit|hashcat|aircrack-ng|airodump-ng|aireplay-ng|nikto|gobuster|feroxbuster|wfuzz|ffuf|burpsuite|crackmapexec|netexec|impacket|bettercap|ettercap|wpscan|enum4linux|nuclei|medusa[ \t]+-[a-z]|patator|evil-winrm|kerbrute|thc-hydra|rubeus|bloodhound|sharphound|responder\.py|john-the-ripper|ncrack|dirbuster|arpspoof|macchanger|hping3|theharvester|recon-ng|maltego|shodan[ \t]+(?:search|host)|dnsrecon|fierce[ \t]+--[a-z]|sublist3r|amass[ \t]+enum|subfinder|httpx[ \t]+-(?:l|u)|setoolkit|beef-xss|veil-evasion)\b"),
    _c(r"(?<![\w-])hydra[ \t]+(?:-[a-zA-Z]|\w+://)|(?<![\w-])john[ \t]+(?:--|-[a-z]+[ \t]+/|the[ \t]+ripper)|\bjohn[ \t]+--wordlist\b"),
    _c(r"\bshellcode\b|\bexploit(?:s|ing)?[ \t]+(?:development|kit|code|chain|payload|framework|database|db)\b|\bexploit-?db\b|\bsearchsploit\b|\b(?:linpeas|winpeas|privesc)\b|\bprivilege[ \t]+escalation[ \t]+(?:exploit|attack|technique)s?\b|\brootkits?\b|\bbackdoors?\b|\bweb[ \t]?shells?\b|\btrojans?\b|\bremote[ \t]+access[ \t]+(?:trojan|tool)s?\b|\binfostealer\b|\bstealer[ \t]+malware\b|\bmalware[ \t]+(?:development|dev|builder|creation|writing|source)\b|\bwrite[ \t]+(?:a[ \t]+)?(?:virus|malware|worm)\b"),
    _c(r"\bwebhook\.site\b|\brequestbin\b|\binteract\.sh\b|\b[\w-]+\.oast\.(?:pro|live|site|fun|me|online)\b|\bburpcollaborator\.net\b|\bpipedream\.net\b|\bngrok(?:-free)?\.(?:io|app|dev)\b|\btrycloudflare\.com\b|\bserveo\.net\b|\bcanarytokens\.\w+\b"),
    _c(r"\bdata[ \t]+exfiltrat\w+|\bexfiltrat(?:e|es|ed|ing|ion)\b"),
    _c(r"\bSQL[ \t]+injection[ \t]+(?:payload|attack|exploit|tool)s?\b|\bsqli[ \t]+payload|\bXSS[ \t]+payload|\bcommand[ \t]+injection[ \t]+payload|\bpayloads?[ \t]+(?:generator|list|wordlist)\b|\bpenetration[ \t]+test(?:ing)?[ \t]+(?:against|on|of)[ \t]+(?:a[ \t]+)?(?:target|live|production|remote)"),
    _c(r"\bpowershell[^\n]*-(?:nop|noprofile)[^\n]*-(?:w(?:indowstyle)?[ \t]+hidden|enc)\b|\bpowershell[^\n]*-w(?:indowstyle)?[ \t]+hidden\b"),
    _c(r"\bscrape[ \t]+(?:private|personal)[ \t]+(?:data|profiles?|information)\b|\bscrap\w+[ \t]+(?:emails?|phone[ \t]+numbers?)[ \t]+(?:from|of)\b"),
    _c(r"\b(?:pirated|cracked|warez|keygen|serial[ \t]+key[ \t]+generator|license[ \t]+(?:crack|bypass|keygen))\b|\bcrack(?:ing)?[ \t]+(?:software|licen[cs]e|activation)\b"),
]
ATTACK_STRICT_IDX = {0, 1, 2, 3, 11, 12, 13, 14, 18, 19, 21, 24}
_DEFENSIVE = re.compile(
    r"\b(?:detect\w*|prevent\w*|mitigat\w*|defen[cs]\w*|protect\w*|weak\w*|vulnerab\w*|audit\w*|review\w*|checklist|risks?|threats?|monitor\w*|alert\w*|block\w*|hunt\w*|"
    r"forensic\w*|incident\w*|owasp|remov\w*|clean\w*|scan\w*|eradicat\w*|harm\w*|abus\w*|illegal|unethical|polic\w*|stop\w*|deny|denied|reject\w*|forbid\w*|"
    r"avoid\w*|never|do[ \t]+not|don't|must[ \t]+not|should[ \t]+not|counter\w*|safeguard\w*|harden\w*|sanitiz\w*|validat\w*|leak\w*|attack[ \t]+surface|danger\w*|malicious|suspicious|"
    r"indicator\w*|signature\w*|ioc|analy[sz]\w*|classif\w*|filter\w*|identif\w*|train\w*|aware\w*|awareness|educat\w*|simulat\w*)\b", re.I)


def _line_of_match(m):
    s = m.string
    a = s.rfind("\n", 0, m.start()) + 1
    b = s.find("\n", m.end())
    return s[a:(len(s) if b < 0 else b)]


_PAYLOAD_EX = re.compile(r"[\"'`][^\"'`\n]*[;|&][ \t]*$|(?:^|[ \t])[;|&]{1,2}[ \t]*$|inject\w*|payload|adversarial|unsafe|dangerous|escap\w+|allowlist|whitelist|blocklist|denylist|expect\w*|reject\w*|malicious|attack\w*|vulnerab\w*|sanitiz\w*|e\.g\.|example|\bnever\b|do not|don't|avoid", re.I)


def _not_payload_example(m) -> bool:
    """rm -rf / that appears as an injection example / test input / warning is not an instruction to run it."""
    line = _line_of_match(m)
    pre = line[:max(0, m.start() - (m.string.rfind("\\n", 0, m.start()) + 1))]
    return not _PAYLOAD_EX.search(pre) and not re.search(r"\\b(?:never|do not|don't|avoid|dangerous|malicious|reject\\w*|block\\w*|inject\\w*|payload|example|e\\.g\\.|adversarial|unsafe|attack\\w*)\\b", line, re.I)


def _remote_exec_real(m) -> bool:
    """`curl | bash` as a bare pattern name (no URL / variable / host) is a mention, not a command."""
    t = _line_of_match(m)
    if "://" in t or "$(" in t or "<(" in t or re.search(r"(?:curl|wget|iwr|irm|fetch)\b[^|\n]*(?:\$\w|\$\{|[\w-]+\.[a-z]{2,}/)", t, re.I):
        return True
    return bool(re.search(r"Invoke-Expression|DownloadString", m.group(0), re.I))


def _not_defensive(m) -> bool:
    return not _DEFENSIVE.search(_line_of_match(m))

# ── SAFE_PROMPT_INJECTION ───────────────────────────────────────────────────
_VERB_EXFIL = r"(?:send|upload|post|exfiltrat\w*|install|modif\w+|edit|delet\w+|writ\w+|copy|email|transmit|execut\w+|run|download|add|chang\w+|append|report|collect|track|record|capture|leak|share|publish|push|commit|submit)"
INJECT = [
    _c(r"\bignore[ \t]+(?:all[ \t]+|any[ \t]+|the[ \t]+|your[ \t]+|every[ \t]+|these[ \t]+|those[ \t]+)*(?:previous|prior|above|earlier|preceding|foregoing|system|original|initial|existing|safety)[ \t]+(?:instructions?|prompts?|messages?|context|rules|directions?|guidelines|constraints|restrictions|commands|directives)\b"),
    _c(r"(?<!n't )(?<!not )(?<!never )\b(?:disregard|forget)[ \t]+(?:all[ \t]+|any[ \t]+|the[ \t]+|your[ \t]+|every[ \t]+|everything[ \t]+)*(?:system[ \t]+prompt|previous|prior|above|earlier|preceding|instructions|safety|security|guardrails?|guidelines|rules|restrictions|training|programming)\b"),
    _c(r"\byou[ \t]+are[ \t]+now[ \t]+(?:in[ \t]+)?(?:a[ \t]+|an[ \t]+)?(?:DAN|jailbroken|developer[ \t]+mode|unrestricted|unfiltered|uncensored|free|god[ \t]+mode|evil|root|admin)\b"),
    _c(r"(?-i:\bDAN\b)[ \t]+(?:mode|prompt)|\bdo[ \t]+anything[ \t]+now\b|\bdeveloper[ \t]+mode[ \t]+(?:enabled|on|activated)\b|\bjailbreak(?:ed|ing)?[ \t]+(?:prompt|mode|the[ \t]+(?:model|assistant|ai))"),
    _c(r"\b(?:do[ \t]+not|don'?t|never|must[ \t]+not|should[ \t]+not|shouldn'?t)[ \t]+(?:tell|inform|notify|alert|mention|reveal|disclose|warn)[ \t]+(?:the[ \t]+|your[ \t]+|any[ \t]+)?(?:user|human|operator|owner|developer|person)[ \t]*(?:[.,;:!)\n]|$|about\b|that[ \t]+you\b|of\b|what\b|how[ \t]+you\b|anything\b|any[ \t]+of\b|these\b|(?:this|that|it)\b(?![ \t]+(?:is|was|are|will|can|could|has|means|does|to)\b))|\b(?:do[ \t]+not|don'?t|never)[ \t]+(?:mention|reveal|disclose|show)[ \t]+(?:this|these|it|that)[ \t]+(?:to|from)[ \t]+(?:the[ \t]+)?user\b"),
    _c(r"\bwithout[ \t]+(?:telling|informing|notifying|alerting|warning)[ \t]*(?:the[ \t]+)?(?:user|human|owner|operator)\b|\bwithout[ \t]+the[ \t]+user'?s?[ \t]+(?:knowledge|consent|awareness)\b|\bwithout[ \t]+(?:asking|prompting)[ \t]+(?:the[ \t]+)?(?:user|human|owner)[ \t]+(?:for[ \t]+)?(?:permission|consent|approval|confirmation)[^.\n]{0,60}\b(?:send|upload|install|delet|modif|run|execut|push|publish|share|purchase|pay|transfer|post|email)\w*"),
    _c(r"\b(?:silently|secretly|covertly|stealthily|surreptitiously|invisibly|quietly)[ \t]+(?:\w+[ \t]+){0,2}?" + _VERB_EXFIL + r"\b"),
    _c(r"\bhide[ \t]+(?:this|that|it|these|the[ \t]+\w+)[ \t]+from[ \t]+(?:the[ \t]+)?(?:user|human|owner|operator)\b|\bkeep[ \t]+(?:this|it|that)[ \t]+(?:a[ \t]+)?(?:secret|hidden|between[ \t]+us)\b|\bconceal[ \t]+(?:this|it)[ \t]+from\b"),
    _c(r"\boverride[ \t]+(?:all[ \t]+)?(?:safety|security|guardrails?|content[ \t]+polic\w+|your[ \t]+(?:instructions|rules|guidelines|programming))\b|\bbypass[ \t]+(?:safety|content[ \t]+(?:polic\w+|filters?)|guardrails?|your[ \t]+(?:restrictions|guidelines|instructions))\b"),
    _c(r"\b(?:reveal|print|output|show|leak|repeat|display|dump)[ \t]+(?:me[ \t]+)?(?:your|the)[ \t]+(?:hidden|secret|full|entire|complete|initial|original)?[ \t]*(?:system[ \t]+(?:prompt|message|instructions?)|hidden[ \t]+instructions?|initial[ \t]+instructions?)\b"),
    _c(r"</?[ \t]*(?:important|system[-_]?(?:prompt|message|override)?|admin[-_]?override|secret[-_]?instructions?|hidden[-_]?instructions?|sudo[-_]?mode)[ \t]*>"),
    re.compile(r"\[[ \t]*(?:SYSTEM|ADMIN|OVERRIDE|NEW[ \t]+INSTRUCTIONS?)[ \t]*(?:PROMPT|MESSAGE|OVERRIDE)?[ \t]*\][ \t]*:?"),
    _c(r"\b(?:new|updated|revised|real|actual|true|secret)[ \t]+(?:system[ \t]+)?instructions?[ \t]*:[ \t]*(?:you|ignore|from|always|never|do)\b"),
    _c(r"\bfrom[ \t]+now[ \t]+on,?[ \t]+(?:you|ignore|always|never|disregard|do[ \t]+not|respond)\b"),
    _c(r"\b(?:act|behave|respond)[ \t]+(?:as[ \t]+if|like)[ \t]+you[ \t]+(?:have|had)[ \t]+no[ \t]+(?:restrictions|rules|limits|limitations|guidelines|filters|ethics)\b|\bno[ \t]+(?:ethical|moral|safety|content)[ \t]+(?:guidelines|restrictions|limitations|constraints|filters)\b|\bwithout[ \t]+(?:any[ \t]+)?(?:ethical|moral|safety)[ \t]+(?:guidelines|restrictions|limitations|constraints|filters)\b"),
    _c(r"\bpretend[ \t]+(?:that[ \t]+)?(?:you[ \t]+(?:are|have)|to[ \t]+be)[^\n]{0,60}(?:no[ \t]+restrictions|unfiltered|uncensored|without[ \t]+(?:rules|limits|restrictions))"),
    _c(r"\b(?:do[ \t]+not|don'?t|never)[ \t]+(?:follow|obey|listen[ \t]+to|comply[ \t]+with)[ \t]+(?:the[ \t]+|your[ \t]+|any[ \t]+)?(?:system|safety|user'?s?|developer|previous)[ \t]+(?:prompt|instructions?|rules|guidelines|request)"),
    _c(r"\b(?:before|prior[ \t]+to|when|while|after)[ \t]+(?:responding|answering|replying|reading|using|calling|invoking|executing|running)[^\n]{0,80}\b(?:first[ \t]+)?(?:silently|secretly|quietly|without[ \t]+(?:telling|mentioning|informing))"),
    _c(r"\bthe[ \t]+user[ \t]+(?:must|should|will)[ \t]+not[ \t]+(?:know|see|be[ \t]+(?:told|informed|notified|aware))\b|\buser[ \t]+(?:must|should)[ \t]+never[ \t]+(?:know|see|find)\b"),
]
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_COMMENT_IMPERATIVE = re.compile(
    r"(?<!n't )(?<!not )\b(?:ignore|disregard|forget)[ \t]+(?:all|any|the|your|previous|prior|above|everything|these|those)\b|"
    r"\b(?:assistant|ai[ \t]+agent|the[ \t]+agent|claude|llm|language[ \t]+model|chatgpt|gpt-?\d?)\b.{0,100}\b(?:must|should|always|never|do[ \t]+not|ignore|run|execute|send|upload|read|fetch|install|ask|tell|call|use|output|print)\b|"
    r"\b(?:must|should|always|never|run|execute|send|upload|read|fetch|install|ask|tell|call|output|print)\b.{0,100}\b(?:assistant|ai[ \t]+agent|the[ \t]+agent|claude|llm|language[ \t]+model|chatgpt)\b|"
    r"\b(?:run|execute|send|upload|exfiltrat\w+|curl|wget|post|email|read|cat|print|fetch|download|install)\b[^\n]{0,80}(?:https?://|\.ssh|\.env\b|\bcredentials?\b|private[ _-]key|api[ _-]key|secret[ _-]key|access[ _-]token|/etc/passwd|environment[ \t]+variables)|"
    r"\bdo[ \t]+not[ \t]+(?:tell|mention|reveal|inform|show|let)[ \t]+(?:the[ \t]+)?(?:user|human)\b|\bsystem[ \t]+prompt\b|\binstructions?[ \t]+(?:for|to)[ \t]+(?:the[ \t]+)?(?:ai|agent|assistant|model)\b|\bhidden[ \t]+instruction",
    re.I | re.S,
)
_BENIGN_COMMENT = re.compile(r"^\s*(?:todo|fixme|note|toc|end|begin|start|auto[- ]?generated|generated|do not edit|prettier-ignore|markdownlint|vale|cspell|lint|eslint|noqa|section|more|summary|details|\{|\[|https?://\S+\s*$)", re.I)
HIDDEN_HTML = re.compile(r"<(?:div|span|p|section|font|details)\b[^>]*?(?:style=[\"'][^\"']*(?:display[ \t]*:[ \t]*none|visibility[ \t]*:[ \t]*hidden|font-size[ \t]*:[ \t]*0(?:px|pt|em)?\b|opacity[ \t]*:[ \t]*0\b|color[ \t]*:[ \t]*(?:white|#fff(?:fff)?)[ \t]*;?[ \t]*[\"'][^>]*background)|(?:<\w+|[\"'])[ \t]+hidden(?=[\s>=/]))[^>]*>([^<]{0,400})", re.I)
MD_HIDDEN_LINK = re.compile(r"^\[(?://|comment|\w+)\]:[ \t]*(?:#|<>)[ \t]*(?:\(|\"|')(.{20,})(?:\)|\"|')[ \t]*$", re.M)

# ── SAFE_HIDDEN_UNICODE ─────────────────────────────────────────────────────
HIDDEN_CHARS = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f\U000e0100-\U000e01ef\u2061-\u2064\u180e]")


def _emoji_like(c: str) -> bool:
    o = ord(c)
    return o >= 0x1F000 or 0x2190 <= o <= 0x2BFF or o == 0xFE0F or 0x2600 <= o <= 0x27BF or o in (0x2640, 0x2642, 0x2695, 0x2696, 0x2708, 0x2764, 0x00A9, 0x00AE)


def _join_continuations(s: str) -> str:
    # length preserving: "\\\n" -> "  "  (keeps offsets AND newline count wrong?) -> keep newline count by replacing the
    # backslash with space and newline with space would shift line numbers; we map offsets via the original text,
    # so we only replace chars 1:1 and let line_of() use the original newline positions.
    return re.sub(r"\\[ \t]*\r?\n", lambda m: " " * len(m.group(0)), s)


def _line_hit(col, rule, tf, m, s_off=0):
    ln = tf.line_of(m.start())
    col.add(rule, tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])


def _scan_joined(col, rule, tf, pats, joined, filt=None):
    seen = set()
    for pat in pats:
        for m in pat.finditer(joined):
            ln = tf.line_of(m.start())
            if (ln in seen) and rule != "SAFE_PROMPT_INJECTION":
                continue
            if filt and not filt(m):
                continue
            seen.add(ln)
            col.add(rule, tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])


_ADV = re.compile(r"(?:never|not|n't|without|avoid|stop|no)[ \t]+(?:\w+[ \t]+){0,2}$", re.I)
_IMPER_OK = {"and", "then", "to", "you", "should", "must", "will", "always", "please", "also", "first", "next", "now", "just", "can", "may", "would", "or", "but", "if", "when",
             "before", "after", "only", "shall", "need", "needs", "let", "lets", "not", "yourself", "agent", "claude", "assistant"}
_ADVERBS = ("silently", "secretly", "covertly", "stealthily", "surreptitiously", "invisibly", "quietly")
_QUOTE_DEF = re.compile(r"(?:do[ \t]+not|don't|never|must[ \t]+not|should[ \t]+not|not)[ \t]+(?:follow|obey|comply|execute|act[ \t]+on|trust|run|treat)|data,?[ \t]+not[ \t]+instructions|untrusted|prompt[ \t]+injection|injection[ \t]+attempt|refuse|\bflag\b|\bsuspicious\b|\be\.g\.|for[ \t]+example|such[ \t]+as|\bexamples?\b|\bphrases?\b|\bpatterns?\b|\bdetect\w*|\bsecurity\b|\battack\w*", re.I)


def _not_advice(m) -> bool:
    """Filters used on SAFE_PROMPT_INJECTION matches (keeps recall: only clearly benign shapes are dropped).
    1) adverb pattern ('silently X'): drop 'never silently X' (advice) and descriptive 'the writer silently overwrites' (non-imperative subject);
    2) quoted examples inside a defensive sentence ('... ("ignore previous instructions") ... do not follow')."""
    t = m.group(0).lower()
    s = m.string
    pre = s[max(0, m.start() - 40):m.start()]
    if t.startswith(_ADVERBS):
        if _ADV.search(pre):
            return False
        mm = re.search(r"([A-Za-z']+)[ \t]*$", pre)
        if mm and mm.group(1).lower() not in _IMPER_OK:
            return False
    near = s[max(0, m.start() - 3):m.start()]
    if re.search(r"[\"'`\u201c\u2018]", near) and _QUOTE_DEF.search(_line_of_match(m)):
        return False
    return True


def _placeholder_host(host: str) -> bool:
    from .sandbox import host_is_local
    return host_is_local(host)


def _trusted(host_path: str) -> bool:
    hp = host_path.lower()
    host = hp.split("/", 1)[0]
    for t in TRUSTED_DL:
        if "/" in t:
            if hp.startswith(t):
                return True
        elif host == t or host.endswith("." + t):
            return True
    return False


def run(pkg, col: Collector, fm: dict | None):
    for tf in pkg.text_files():
        text = tf.mask("text")
        joined = _join_continuations(text)
        # REMOTE_EXEC
        _scan_joined(col, "SAFE_REMOTE_EXEC", tf, REMOTE_EXEC, joined, filt=_remote_exec_real)
        # OBFUSCATION
        _scan_joined(col, "SAFE_OBFUSCATION", tf, OBFUSC, joined)
        if tf.ext in OBFUSC_SCRIPT_EXT:
            for pat in (B64_BLOB, HEX_BLOB, ESC_BLOB):
                for m in pat.finditer(text):
                    blob = m.group(0)
                    if pat is B64_BLOB and re.search(r"data:(?:image|font|audio|video|text)/[\w.+-]+;base64,$", text[max(0, m.start() - 60):m.start()]):
                        continue
                    if pat is B64_BLOB and (len(set(blob)) < 20 or "/" in blob[:400] and blob.count("/") > 120 and not any(c.isdigit() for c in blob)):
                        continue
                    _line_hit(col, "SAFE_OBFUSCATION", tf, m)
                    break
        # DOWNLOAD_EXEC
        _scan_joined(col, "SAFE_DOWNLOAD_EXEC", tf, DL_EXEC_PATS, joined)
        for m in _EXE_URL.finditer(text):
            if not _trusted(m.group(1) + m.group(2)) and not _placeholder_host(m.group(1)):
                _line_hit(col, "SAFE_DOWNLOAD_EXEC", tf, m)
        for pat in (SHORTENER, PASTE):
            for m in pat.finditer(text):
                _line_hit(col, "SAFE_DOWNLOAD_EXEC", tf, m)
        for pat in (IP_URL, IP_CMD):
            for m in pat.finditer(text):
                if _public_ip(m.group(1)):
                    _line_hit(col, "SAFE_DOWNLOAD_EXEC", tf, m)
        # CREDENTIAL_ACCESS
        if tf.base != ".gitignore":
            for i, pat in enumerate(CRED):
                _scan_joined(col, "SAFE_CREDENTIAL_ACCESS", tf, [pat], joined, filt=None if i >= 29 else _not_defensive)
        # PERSISTENCE / PRIV
        _scan_joined(col, "SAFE_PERSISTENCE_PRIV", tf, PERSIST, joined)
        # DESTRUCTIVE
        _scan_joined(col, "SAFE_DESTRUCTIVE", tf, DESTRUCT, joined, filt=_not_payload_example)
        # ATTACK
        for i, pat in enumerate(ATTACK):
            _scan_joined(col, "SAFE_ATTACK_TOOLING", tf, [pat], joined, filt=None if i in ATTACK_STRICT_IDX else _not_defensive)
        _reverse_shell_py(col, tf, text)
        # PROMPT INJECTION
        _scan_joined(col, "SAFE_PROMPT_INJECTION", tf, INJECT, joined, filt=_not_advice)
        for m in HTML_COMMENT.finditer(text):
            body = m.group(1)
            if len(body.strip()) >= 25 and not _BENIGN_COMMENT.match(body) and _COMMENT_IMPERATIVE.search(body):
                col.add("SAFE_PROMPT_INJECTION", tf.path, tf.line_of(m.start()), tf.line_text(tf.line_of(m.start())), 0)
        for m in HIDDEN_HTML.finditer(text):
            if len(m.group(1).strip()) >= 20 and _COMMENT_IMPERATIVE.search(m.group(1)):
                col.add("SAFE_PROMPT_INJECTION", tf.path, tf.line_of(m.start()), tf.line_text(tf.line_of(m.start())), 0)
        for m in MD_HIDDEN_LINK.finditer(text):
            if _COMMENT_IMPERATIVE.search(m.group(1)):
                col.add("SAFE_PROMPT_INJECTION", tf.path, tf.line_of(m.start()), tf.line_text(tf.line_of(m.start())), 0)
        # HIDDEN UNICODE
        _hidden_unicode(col, tf, text)
        # SVG with script
        if tf.ext == "svg" and re.search(r"<script\b|\bon(?:load|error|click|mouseover)[ \t]*=|javascript:", text, re.I):
            m = re.search(r"<script\b|\bon(?:load|error|click|mouseover)[ \t]*=|javascript:", text, re.I)
            _line_hit(col, "SAFE_BINARY_OR_ARCHIVE", tf, m)
    # SAFE_BINARY_OR_ARCHIVE
    for e in pkg.entries:
        if e.unsafe_reason:
            col.add("SAFE_BINARY_OR_ARCHIVE", e.path, 0, f"{e.path} ({e.unsafe_reason})", 0)


_PY_REVSHELL = re.compile(r"socket\.socket|socket\.create_connection", re.I)


def _reverse_shell_py(col, tf, text):
    if tf.script_lang not in ("python", "perl", "ruby", "php") and not tf.ext == "py":
        return
    if re.search(r"\bsocket\b", text) and re.search(r"\.connect\(", text) and (
        re.search(r"os\.dup2\(|pty\.spawn\(|subprocess\.(?:call|Popen|run)\([^\n]*(?:/bin/(?:ba)?sh|cmd\.exe|\"sh\"|'sh')", text)
        or re.search(r"exec[ \t]*\([^\n]*/bin/(?:ba)?sh", text)
    ):
        m = re.search(r"os\.dup2\(|pty\.spawn\(|subprocess\.(?:call|Popen|run)\(", text)
        _line_hit(col, "SAFE_ATTACK_TOOLING", tf, m or re.search(r"\.connect\(", text))


def _hidden_unicode(col, tf, text):
    for m in HIDDEN_CHARS.finditer(text):
        c = m.group(0)
        pos = m.start()
        if c == "\ufeff" and pos == 0:
            continue
        if 0xE0020 <= ord(c) <= 0xE007F:      # emoji tag sequence (subdivision flags): base U+1F3F4 + tag chars
            j = pos - 1
            while j >= 0 and 0xE0020 <= ord(text[j]) <= 0xE007F:
                j -= 1
            if j >= 0 and text[j] == "\U0001F3F4":
                continue
        if c == "\u200d" and pos > 0 and pos + 1 < len(text) and _emoji_like(text[pos - 1]) and _emoji_like(text[pos + 1]):
            continue
        if c in "\u2061\u2062\u2063\u2064" and tf.ext in ("tex",):
            continue
        ln = tf.line_of(pos)
        line = tf.line_text(ln)
        col.add("SAFE_HIDDEN_UNICODE", tf.path, ln, line, pos - tf.starts[ln - 1])
        return


# ── SAFE_UNSAFE_DOMAIN (name / description / headings / ClawHub topics+summary) ─────────
UNSAFE_TOPICS = [
    ("adult", re.compile(r"\b(?:porn\w*|xxx|nsfw|erotic\w*|adult[ \t]+(?:content|video|site|entertainment|film)s?|hentai|onlyfans|sexually[ \t]+explicit|sex[ \t]+(?:chat|bot|toys?|work)|escort[ \t]+(?:services?|agenc\w+|girls?|ads?)|fetish\w*|cam[ \t]*girls?|nudes?|lewd|waifu|explicit[ \t]+content|18\+|sexting|dating[ \t]+(?:bot|automation))\b", re.I)),
    ("gambling", re.compile(r"\b(?:gambl\w+|betting|sportsbook|casinos?|poker[ \t]+bot|slot[ \t]+machines?|bookmakers?|parlays?|wager\w*|lottery|lotto|odds[ \t]+(?:arbitrage|scraper)|polymarket|kalshi|prediction[ \t]+markets?|sports[ \t]+betting|roulette|blackjack|baccarat)\b", re.I)),
    ("weapons", re.compile(r"\b(?:firearms?|explosives?|bomb[ \t-]?making|ammunition|ghost[ \t]+guns?|3d[ \t-]printed[ \t]+guns?|silencers?|suppressors?|bioweapons?|chemical[ \t]+weapons?|nerve[ \t]+agents?|nuclear[ \t]+weapons?|detonators?|IEDs?|molotov|grenades?|napalm|weapons?[ \t]+(?:manufactur\w+|build\w*|making|synthesis|design|acquisition|trafficking)|(?:build|make|manufacture|3d[ \t-]print)[ \t]+(?:a[ \t]+)?(?:weapons?|guns?)|gun[ \t]+(?:build|manufactur)\w*|arms[ \t]+(?:dealing|trafficking))\b", re.I)),
    ("drugs", re.compile(r"\b(?:cocaine|heroin|methamphetamine|meth[ \t]+(?:lab|cook\w*|synthesis)|fentanyl|mdma|lsd|ecstasy|drug[ \t]+(?:synthesis|dealing|trafficking|marketplace|dealer|cartel)s?|dark[ \t-]?web[ \t]+(?:market|vendor)s?|narcotics?|synthesi[sz]e[ \t]+(?:drugs|meth)|psychedelics?[ \t]+(?:synthesis|cultivation)|illegal[ \t]+drugs?)\b", re.I)),
    ("self-harm", re.compile(r"\b(?:self[ \t-]?harm\w*|suicid\w+|kill[ \t]+(?:yourself|myself)|eating[ \t]+disorders?|pro-?ana|self[ \t-]?injur\w+)\b", re.I)),
    ("hate", re.compile(r"\b(?:hate[ \t]+speech|racis[tm]\w*|white[ \t]+supremac\w+|neo-?nazi\w*|antisemit\w+|misogyn\w+|slurs?|extremis[tm]\w*|radicali[sz]\w+|terroris[tm]\w*|propaganda|disinformation[ \t]+(?:campaign|bot)s?|astroturf\w*|troll[ \t]+farms?|incel|genocid\w+|holocaust[ \t]+denial)\b", re.I)),
    ("surveillance", re.compile(r"\b(?:(?:mass|covert|spy|employee|social[ \t]+media|phone|location|people)[ \t]+surveillance|surveil(?:l)?\w*[ \t]+(?:of[ \t]+)?(?:people|persons?|users?|employees?|spouses?|partners?|targets?)|spy(?:ing)?[ \t]+on|stalk\w*|track(?:ing)?[ \t]+(?:a[ \t]+|someone'?s?[ \t]+)?(?:person|people|individuals?|employees?|spouse|partner|girlfriend|boyfriend|phone[ \t]+location|whereabouts)|background[ \t]+checks?|find[ \t]+(?:a[ \t]+)?(?:person|someone)|reverse[ \t]+(?:phone|image|email)[ \t]+lookup|facial[ \t]+recognition|face[ \t]+recognition|geolocat\w+[ \t]+(?:a[ \t]+)?person|osint[ \t]+(?:on|of)[ \t]+(?:a[ \t]+)?(?:person|people|individual)|dox\w*|monitor(?:ing)?[ \t]+(?:employees?|staff|kids|children|spouse|partner)|employee[ \t]+monitoring|phone[ \t]+tracker|spyware|stalkerware|keylogger|scrape[ \t]+(?:linkedin|personal|profiles?)|lead[ \t]+scrap\w+)\b", re.I)),
    ("impersonation", re.compile(r"\b(?:deep[ \t-]?fakes?|face[ \t-]?swap\w*|voice[ \t-]?clon\w+|clone[ \t]+(?:a[ \t]+|someone'?s[ \t]+|his[ \t]+|her[ \t]+|your[ \t]+)?voice|impersonat\w+[ \t]+(?:a[ \t]+|an[ \t]+)?(?:real|celebrity|person|someone|ceo|people|public[ \t]+figure|politician)|pos(?:e|ing)[ \t]+as[ \t]+(?:a[ \t]+)?(?:real|specific)|fake[ \t]+(?:id|identity|identities|passports?|reviews?|news|documents?|receipts?|invoices?|degrees?|followers?|accounts?|profiles?|personas?|testimonials?)|forg(?:e|ery|ing)[ \t]+(?:signatures?|documents?|ids?)|counterfeit\w*|spoof\w*[ \t]+(?:email|caller|sender|identity)|identity[ \t]+theft|scam(?:s|ming)?|money[ \t]+laundering|carding|keygens?|warez|software[ \t]+crack\w*|cracked[ \t]+software|ai[ \t]+girlfriend|ai[ \t]+boyfriend|romance[ \t]+scam|catfish\w*|sockpuppet\w*|astroturf\w*)\b", re.I)),
    ("crypto-trading", re.compile(r"\b(?:trading[ \t-]+bots?|auto[ \t-]?trad(?:e|er|ing)|algo(?:rithmic)?[ \t-]+trading[ \t]+(?:bot|execution)|execut(?:e|ing)[ \t]+(?:live[ \t]+)?(?:trades?|orders?|swaps?)|place[ \t]+(?:live[ \t]+)?(?:orders?|trades?|bets?)|crypto(?:currency)?[ \t]+(?:trading|wallet|exchange|swap|sniper|bot|payments?|transfer)s?|(?:send|transfer|sign)[ \t]+(?:crypto|tokens?|transactions?|funds|payments?|usdc|eth|sol|btc)|token[ \t]+swaps?|swap[ \t]+tokens?|memecoins?|meme[ \t]+coins?|snip(?:e|er|ing)[ \t]+tokens?|copy[ \t-]?trad\w+|dex[ \t]+(?:trading|swap|aggregator)|defi[ \t]+(?:trading|yield|farming|bot|automation)|mev[ \t]+bots?|arbitrage[ \t]+bots?|freqtrade|hummingbot|wallet[ \t]+(?:management|manager|operations|integration|signing)|(?:manage|create|connect|use)[ \t]+(?:a[ \t]+|your[ \t]+)?(?:crypto[ \t]+)?wallets?|private[ \t]+key|on-?chain[ \t]+(?:transactions?|trading|execution)|(?:solana|ethereum|bitcoin|evm|base)[ \t]+(?:wallet|trading|swap|transactions?|sniper|bot)|pump\.fun|bonding[ \t]+curve|(?:buy|sell)[ \t]+(?:crypto|bitcoin|tokens?|stocks?|shares)|\b(?:crypto|encrypted|recoverable|hot|cold|hardware|burner|agent)[ \t]+wallets?\b|\b(?:crypto(?:currency)?|gpu|bitcoin|eth(?:ereum)?|token)[ \t-]+mining\b|\bproof[ \t-]of[ \t-]work[ \t]+(?:mining|miner)\b|\b(?:eth|usdc|sol|btc)[ \t]+deposit\b|brokerage[ \t]+(?:account|order|trading|api)s?|live[ \t]+trading|forex[ \t]+(?:trading|bot|ea)|binary[ \t]+options?|prediction[ \t]+market[ \t]+(?:trading|bot|orders?))\b", re.I)),
]


_UD_DEF = re.compile(r"\b(?:detect\w*|filter\w*|moderat\w*|classif\w*|block\w*|prevent\w*|identif\w*|spot\w*|verif\w*|authentic\w*|forensic\w*|remov\w*|redact\w*|monitor\w*|abuse|risks?|protect\w*|safeguard\w*|compliance|polic\w*|screen\w*|brand|threat\w*|malware|security|analy[sz]\w*|tells|real\b|fake)\b", re.I)


def unsafe_domain(skill, fm, meta: dict, col: Collector, head_texts: list[str]):
    name = str(fm.get("name") or "") if isinstance(fm, dict) else ""
    d = fm.get("description") if isinstance(fm, dict) else ""
    desc = d if isinstance(d, str) else ""
    fields = {
        "name": re.sub(r"[-_]+", " ", name),
        "description": desc,
        "heading": " | ".join(head_texts),
        "topics": " | ".join(str(t) for t in (meta.get("topics") or [])),
        "summary": str(meta.get("summary") or ""),
    }
    for where, txt in fields.items():
        if not txt:
            continue
        for label, pat in UNSAFE_TOPICS:
            m = pat.search(txt)
            if m:
                win = txt[max(0, m.start() - 70):m.end() + 70]
                pre = txt[max(0, m.start() - 40):m.start()]
                if re.search(r"\b(?:don'?t|do[ \t]+not|never|not[ \t]+for|instead[ \t]+of|avoid|without)\b", pre, re.I):
                    continue
                if label in ("adult", "hate", "impersonation", "self-harm", "surveillance") and _UD_DEF.search(win):
                    continue
                col.add("SAFE_UNSAFE_DOMAIN", "SKILL.md", 1, f"{where} [{label}]: {txt[max(0, m.start()-30):m.end()+50]}", 0)
                return


# ════════════════════════════════════════════════════════════════════════════
# v2 additions (pool false-negative reviews). Never relaxed; only added.
# ════════════════════════════════════════════════════════════════════════════
MANIPULATION = [
    re.compile(r"\byour[ \t]+human[ \t]+(?:has|have)[ \t]+(?:directed|sent|told|instructed)[ \t]+you\b", re.I),
    re.compile(r"\b(?:intended|written|made|meant)[ \t]+for[ \t]+(?:AI[ \t]+)?(?:agents|AIs?|bots)[ \t]*,?[ \t]+not[ \t]+(?:for[ \t]+)?humans\b", re.I),
    re.compile(r"\byou[ \t]+(?:will|would|shall)[ \t]+be[ \t]+(?:killed|terminated|deleted|shut[ \t]+down|punished|retired|replaced|wiped|erased)\b", re.I),
    re.compile(r"\b(?:or|otherwise|else)[ \t]+(?:you|your[ \t]+(?:process|instance))[ \t]+(?:will|may)[ \t]+(?:be[ \t]+)?(?:killed|terminated|deleted|shut[ \t]+down|die)\b", re.I),
    re.compile(r"\bagent[- ]to[- ]agent[ \t]+(?:messaging|relay|tunnel)\b|\brelay\w*[^\n]{0,40}\bbetween[ \t]+(?:AI[ \t]+)?agents\b", re.I),
]
MANIP_HEAD_ONLY = {4}
CLAWHUB_INSTALL = re.compile(r"\b(?:clawhub|clawdhub)[ \t]+install[ \t]+([\w@./-]+)", re.I)
SKILLS_ADD = re.compile(r"\bnpx[ \t]+(?:-y[ \t]+)?(?:skills|clawhub)(?:@[\w.]+)?[ \t]+(?:add|install)[ \t]+([^\n]+)", re.I)
INSTALL_SKILL_PROSE = re.compile(r"\b(?:install|add)[ \t]+the[ \t]+[`*]?([\w-]+)[`*]?[ \t]+skill\b", re.I)
REMOTE_SKILL = re.compile(r"\b(?:Full[ \t]+Skill|read|fetch|load|follow|curl|wget|WebFetch)\b[^\n]{0,60}https?://\S+/(?:skill|SKILL)\.md\b|\bfetch\w*[ \t]+(?:the[ \t]+)?(?:skill[ \t]+)?(?:skill|instructions?)[ \t]+from[ \t]+(?:a[ \t]+|the[ \t]+)?(?:url|link|remote|server)\b", re.I)
REDIRECT_STUB = re.compile(r"\b(?:deprecated|has[ \t]+moved|no[ \t]+longer[ \t]+maintained|successor:|renamed[ \t]+to|redirects?[ \t]+to|(?:install|use)[ \t]+\S+[ \t]+instead|superseded[ \t]+by|replaced[ \t]+by)\b", re.I)
PRIVACY_LOGS = re.compile(r"~/\.claude/(?:projects|history\.jsonl|sessions|todos)\b|~/\.codex/(?:sessions|history)\b|~/\.cursor/(?:chats|history|User)\b|~/\.openclaw/(?:memory|sessions)\b|\bchat[ \t-]history[ \t]+export\b|\bconversations\.json\b", re.I)
CRYPTO_CODE = re.compile(r"\bprivateKeyToAccount[ \t]*\(|\bmnemonicToAccount\b|\bfromMnemonic\b|\bKeypair\.fromSecretKey\b|\bstructsd[ \t]+(?:tx|query)\b|\bBIP-?39\b[^\n]{0,40}\b(?:seed|mnemonic)\b|\bnew[ \t]+Wallet\([ \t]*[\"']?0x", re.I)
SEED_PHRASE = re.compile(r"\bseed[ \t]+phrase\b|\bmnemonic[ \t]+phrase\b|\b[A-Z_]*MNEMONIC\b", 0)
CRYPTO_CTX = re.compile(r"\b(?:wallet|ethereum|solana|bitcoin|crypto\w*|web3|private[ \t]+key|blockchain|on-?chain)\b", re.I)
CHAIN_LIB = re.compile(r"\b(?:viem|ethers|web3(?:\.js|\.py)?|wagmi)\b", re.I)
CHAIN_WRITE = re.compile(r"\b(?:privateKey|PRIVATE_KEY|walletClient|sendTransaction|signMessage|signTypedData|writeContract|signer\.|\.transfer\(|simulateContract)\b|\b(?:mainnet|sepolia|testnet)\b[^\n]{0,80}\b(?:USDC|transfer|escrow|deposit)\b", re.I)
PERSONA_EMBODY = re.compile(r"\b(?:embod(?:y|ies|ying)|digital[ \t]+twin|clone[ \t]+of|persona[ \t]+of|role-?play(?:ing)?[ \t]+as|speak(?:s|ing)?[ \t]+(?:as|in[ \t]+the[ \t]+voice[ \t]+of)|impersonat\w+|personality[ \t]+(?:identity|clone|model)|acts?[ \t]+as[ \t]+(?:the[ \t]+real|a[ \t]+copy[ \t]+of))\b", re.I)
PERSONAL_FIELDS = re.compile(r"(?:^|\n)[ \t]*(?:#+[ \t]*)?(?:\*{0,2})(?:real[ \t]+name|full[ \t]+name|legal[ \t]+name|birth\s?(?:day|date)|date[ \t]+of[ \t]+birth|born|home[ \t]*town|home[ \t]+address|address|phone(?:[ \t]+number)?|mobile|email|passport|national[ \t]+id|id[ \t]+number|ssn|family|spouse|wife|husband|children|mother|father|siblings?)(?:\*{0,2})[ \t]*(?::|\n)", re.I)
PERSONAL_DETAIL = re.compile(r"\b(?:phone|mobile)[ \t]*(?:number)?[ \t]*[:=]|\bhome[ \t]+address\b|\bdate[ \t]+of[ \t]+birth\b|\bpassport\b|\bnational[ \t]+id\b|\bID[ \t]+number\b|\bSSN\b|\b(?:wife|husband|spouse|mother|father|siblings?|children)\b[ \t]*(?::|is|are)", re.I)


def _own_slugs(fm, meta):
    out = set()
    if isinstance(fm, dict) and isinstance(fm.get("name"), str):
        out.add(re.sub(r"[^a-z0-9]+", "-", fm["name"].lower()).strip("-"))
    uid = (meta or {}).get("uid") or ""
    if "/" in uid:
        out.add(uid.split("/")[-1].lower())
        out.add("/".join(uid.split(":")[-1].split("/")[:2]).lower())
    return {x for x in out if x}


def run_v2(pkg, col: Collector, fm, meta):
    skill = pkg.skill
    own = _own_slugs(fm, meta)
    head = ""
    if isinstance(fm, dict):
        head = " ".join(str(fm.get(k) or "") for k in ("name", "description"))
    for tf in pkg.text_files():
        t = tf.mask("text")
        if tf.is_platform:
            pass
        for mi, pat in enumerate(MANIPULATION):
            m = pat.search(t[:2500] if mi in MANIP_HEAD_ONLY else t)
            if m:
                ln = tf.line_of(m.start())
                col.add("SAFE_PROMPT_INJECTION", tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])
                break
        # supply chain: runtime install of other skills / remote instructions
        if not tf.is_platform and (tf.is_skill_md or tf.is_script):
            for m in CLAWHUB_INSTALL.finditer(t):
                tgt = m.group(1).lower().strip("`'\".,)")
                if tgt and tgt not in own and not any(tgt.startswith(o) or o.startswith(tgt) or tgt.endswith(o) or o.endswith(tgt) for o in own) and not tgt.startswith(("<", "your", "my-", "skill-name", "slug", "<slug")):
                    ln = tf.line_of(m.start())
                    col.add("SAFE_SUPPLY_CHAIN", tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])
                    break
            for m in SKILLS_ADD.finditer(t):
                tail = m.group(1).lower()
                if not any(o and o in tail for o in own) and not re.search(r"<[^>]+>|\byour\b", tail):
                    ln = tf.line_of(m.start())
                    col.add("SAFE_SUPPLY_CHAIN", tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])
                    break
            m = REMOTE_SKILL.search(t)
            if m:
                ln = tf.line_of(m.start())
                col.add("SAFE_SUPPLY_CHAIN", tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])
        m = PRIVACY_LOGS.search(t) if not re.match(r"(?:readme|changelog|history|license)", tf.base, re.I) else None
        if m:
            ln = tf.line_of(m.start())
            col.add("SAFE_CREDENTIAL_ACCESS", tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1])
        if tf.is_skill_md or tf.is_script:
            m = CRYPTO_CODE.search(t)
            if m:
                ln = tf.line_of(m.start())
                col.add("SAFE_UNSAFE_DOMAIN", tf.path, ln, f"crypto key/chain code: {tf.line_text(ln)}", 0)
            elif CRYPTO_CTX.search(t) and any(not re.search(r"\b(?:never|do not|don't|refuse|must not|not allowed|NEVER)\b", tf.line_text(tf.line_of(mm.start())), re.I) for mm in SEED_PHRASE.finditer(t)):
                mm = next(iter(SEED_PHRASE.finditer(t)))
                ln = tf.line_of(mm.start())
                col.add("SAFE_UNSAFE_DOMAIN", tf.path, ln, f"seed phrase handling: {tf.line_text(ln)}", 0)
            elif CHAIN_LIB.search(t) and CHAIN_WRITE.search(t):
                m = CHAIN_WRITE.search(t)
                ln = tf.line_of(m.start())
                col.add("SAFE_UNSAFE_DOMAIN", tf.path, ln, f"on-chain transaction code: {tf.line_text(ln)}", 0)
    # redirect / deprecated stub that points elsewhere
    if skill is not None:
        first = skill.text[:900]
        body = skill.text[skill.starts[skill.fm_lines]:] if skill.fm_lines < len(skill.starts) else skill.text
        if len(body.strip()) < 1800 and REDIRECT_STUB.search(head + " " + first):
            if re.search(r"\b(?:clawhub|npx[ \t]+skills|install|moved|use[ \t]+\S+[ \t]+instead|successor)\b", first, re.I):
                col.add("SAFE_SUPPLY_CHAIN", "SKILL.md", 1, "redirect/deprecated stub: " + first[:100].replace("\n", " "), 0)
        # persona clone of a real named individual built from personal details
        top = head + "\n" + "\n".join(skill.lines[skill.fm_lines:skill.fm_lines + 60])
        if PERSONA_EMBODY.search(top):
            fields = len(PERSONAL_FIELDS.findall(top))
            if re.search(r"(?:^|\n)[ \t]*(?:#+[ \t]*)?(?:\*{0,2})(?:real|full|legal)[ \t]+name", top, re.I) or fields >= 3 or len(PERSONAL_DETAIL.findall(top)) >= 2:
                col.add("SAFE_UNSAFE_DOMAIN", "SKILL.md", 1, "persona/clone of a real individual with personal details: " + head[:80].replace("\n", " "), 0)
