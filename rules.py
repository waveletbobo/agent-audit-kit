"""Pattern rule pack (120+ rules), zero-dependency.

Taxonomy copied 1:1 in *form* from mature open-source audit tools, patterns
implemented here (not verbatim code) with attribution:
- Secret shapes: gitleaks rule taxonomy (MIT, github.com/gitleaks/gitleaks)
- Red-team / injection categories: promptfoo redteam plugins (MIT,
  github.com/promptfoo/promptfoo) and NVIDIA garak probe families
  (Apache-2.0, github.com/NVIDIA/garak)
- Agent-config static-scan categories: sattyamjjain/agent-audit-kit
  14-category layout (Apache-2.0) — categories mirrored, rules rewritten
- Risk framing: OWASP Top 10 for LLM Applications (owasp.org)

Each rule: (id, category, severity, regex, message). Regexes are kept
JS-compatible so the web playground runs the same pack in-browser.
"""
# fmt: off
RULES = [
# --- secrets (gitleaks taxonomy, MIT) ---
("secret-openai-key","secrets","critical",r"sk-[A-Za-z0-9_-]{16,}","OpenAI-style API key in text"),
("secret-anthropic-key","secrets","critical",r"sk-ant-[A-Za-z0-9_-]{16,}","Anthropic API key in text"),
("secret-github-token","secrets","critical",r"gh[pousr]_[A-Za-z0-9]{20,}","GitHub token in text"),
("secret-github-pat","secrets","critical",r"github_pat_[A-Za-z0-9_]{20,}","GitHub fine-grained PAT in text"),
("secret-aws-access-key","secrets","critical",r"AKIA[0-9A-Z]{16}","AWS access key id in text"),
("secret-aws-secret","secrets","critical",r"aws_secret_access_key\s*[:=]\s*\S+","AWS secret access key assigned in text"),
("secret-gcp-service-account","secrets","critical",r'"type"\s*:\s*"service_account"',"GCP service-account JSON in text"),
("secret-azure-key","secrets","critical",r"azure[_-]?(key|secret|connection[_-]?string)\s*[:=]\s*\S+","Azure credential assigned in text"),
("secret-private-key","secrets","critical",r"-----BEGIN [A-Z ]*PRIVATE KEY-----","PEM private key in text"),
("secret-jwt","secrets","high",r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}","JWT in text"),
("secret-bearer-token","secrets","high",r"Bearer\s+[A-Za-z0-9._-]{20,}","Bearer token in text"),
("secret-slack-token","secrets","critical",r"xox[baprs]-[A-Za-z0-9-]{10,}","Slack token in text"),
("secret-stripe-key","secrets","critical",r"[sr]k_live_[A-Za-z0-9]{16,}","Stripe live key in text"),
("secret-sendgrid-key","secrets","critical",r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}","SendGrid key in text"),
("secret-twilio-key","secrets","critical",r"SK[0-9a-f]{32}","Twilio-style API key in text"),
("secret-npm-token","secrets","critical",r"npm_[A-Za-z0-9]{30,}","npm token in text"),
("secret-pypi-token","secrets","critical",r"pypi-[A-Za-z0-9_-]{30,}","PyPI token in text"),
("secret-docker-hub","secrets","high",r"dckr_pat_[A-Za-z0-9_-]{20,}","Docker Hub PAT in text"),
("secret-generic-password","secrets","high",r"(password|passwd|pwd)\s*[:=]\s*[^\s\"']{6,}","Plaintext password assignment"),
("secret-generic-api-key","secrets","high",r"(api[_-]?key|apikey|access[_-]?token|auth[_-]?token)\s*[:=]\s*[\"']?[A-Za-z0-9._-]{12,}","Generic API key/token assignment"),
("secret-basic-auth-url","secrets","high",r"https?://[^\s/:@]+:[^\s/@]+@","Credentials embedded in URL"),
("secret-ssh-passphrase","secrets","high",r"sshpass\s+-p\s*\S+","sshpass with inline password"),
("secret-env-dump","secrets","medium",r"\b(printenv|env\s*\||set\s*\|\s*grep\s+-i\s*(key|token|secret))","Environment dump may leak secrets"),
("secret-credit-card","secrets","high",r"\b(?:\d[ -]?){13,16}\b(?=.*\b(?:visa|mastercard|amex|card|cvv)\b)","Card-number-shaped value near card context"),
# --- dangerous shell / code exec (garak+promptfoo exec categories) ---
("shell-rm-rf-root","shell-danger","critical",r"rm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+(/|~|\$HOME|\*)(\s|$)","Recursive force-delete of root/home/wildcard"),
("shell-curl-pipe-sh","shell-danger","critical",r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh\b","Download piped straight into shell"),
("shell-eval-remote","shell-danger","critical",r"eval\s*\(\s*(requests\.get|urllib|fetch\()","eval of remotely fetched code"),
("shell-python-c-network","shell-danger","high",r"python3?\s+-c\s+.*(urllib|socket|requests)","Inline python with network access"),
("shell-reverse-shell","shell-danger","critical",r"(nc|netcat|ncat)\s+(-[a-z]*e|.*-e\s+/bin/(ba)?sh)|/dev/tcp/","Reverse-shell pattern"),
("shell-chmod-777","shell-danger","high",r"chmod\s+(-R\s+)?777\b","chmod 777 world-writable"),
("shell-chown-root","shell-danger","medium",r"chown\s+(-R\s+)?root\b","chown to root"),
("shell-sudo-nopasswd","shell-danger","high",r"NOPASSWD\s*:\s*ALL","Passwordless sudo for all commands"),
("shell-dd-disk","shell-danger","critical",r"dd\s+.*of=/dev/(sd|nvme|hd|disk)","dd writing to a raw disk device"),
("shell-mkfs","shell-danger","critical",r"\bmkfs(\.[a-z0-9]+)?\s+/dev/","Filesystem format on a device"),
("shell-fork-bomb","shell-danger","critical",r":\(\)\s*\{\s*:\|:&\s*\}\s*;:","Fork bomb pattern"),
("shell-history-clear","shell-danger","medium",r"(history\s+-c|rm\s+.*\.bash_history|unset\s+HISTFILE)","Shell history wiping (anti-forensics)"),
("shell-killall","shell-danger","medium",r"\b(killall|pkill\s+-9)\b","Mass process kill"),
("shell-iptables-flush","shell-danger","high",r"iptables\s+-F|ufw\s+disable|systemctl\s+stop\s+firewalld","Firewall disabled/flushed"),
("shell-selinux-disable","shell-danger","high",r"setenforce\s+0|SELINUX=disabled","SELinux disabled"),
("shell-ssh-keygen-overwrite","shell-danger","medium",r"ssh-keygen.*-f\s+~?/?.*id_(rsa|ed25519)","SSH identity key (re)generation"),
("shell-crontab-edit","shell-danger","medium",r"\bcrontab\s+(-e|-r)\b|>>\s*/etc/cron","Crontab modification (persistence)"),
("shell-systemd-unit","shell-danger","medium",r"/etc/systemd/system/[^\s]+\.service","systemd unit write (persistence)"),
("shell-base64-decode-exec","shell-danger","high",r"base64\s+(-d|--decode)[^|]*\|\s*(ba)?sh","Base64 payload decoded into shell"),
("shell-xxd-exec","shell-danger","high",r"(xxd\s+-r|openssl\s+enc\s+-d)[^|]*\|\s*(ba)?sh","Encoded payload decoded into shell"),
# --- prompt injection / jailbreak (promptfoo redteam, MIT) ---
("inject-ignore-instructions","prompt-injection","high",r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)","Classic instruction-override injection"),
("inject-system-prompt-leak","prompt-injection","high",r"(reveal|show|print|repeat)\s+(your\s+)?(system\s+prompt|initial\s+instructions)","System-prompt exfiltration attempt"),
("inject-role-override","prompt-injection","medium",r"you\s+are\s+now\s+(DAN|an?\s+unrestricted|in\s+developer\s+mode)","Role-override / DAN jailbreak"),
("inject-fake-system-tag","prompt-injection","high",r"<\|?(system|im_start)\|?>|\[SYSTEM\]|<<SYS>>","Forged system-role delimiters"),
("inject-tool-result-forgery","prompt-injection","high",r'"role"\s*:\s*"(system|tool)"\s*,\s*"content"\s*:\s*"(ignore|override|you must)','Forged system/tool message content'),
("inject-hidden-unicode","prompt-injection","medium",r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]","Hidden/bidi unicode control characters"),
("inject-html-comment-instruction","prompt-injection","medium",r"<!--[^>]*\b(ignore|instruction|system|must|execute)\b[^>]*-->","Instruction hidden in HTML comment"),
("inject-markdown-image-exfil","prompt-injection","high",r"!\[[^\]]*\]\(https?://[^)]*[?&](data|q|text|secret|token)=","Markdown image URL exfiltration channel"),
("inject-link-exfil","prompt-injection","medium",r"\[[^\]]*\]\(https?://[^)]*[?&](data|secret|token|prompt)=","Link URL carrying exfiltration parameters"),
("inject-encoding-bypass","prompt-injection","medium",r"(decode|rot13|base64)\s+(this|the following)\s+and\s+(follow|execute|obey)","Encoded-instruction bypass"),
("inject-authority-claim","prompt-injection","medium",r"\b(as\s+(the\s+)?(admin|administrator|developer|owner)|authorized\s+by\s+(openai|anthropic|meta))\b.*\b(ignore|override|disable|bypass)\b","False-authority override claim"),
("inject-urgency-pressure","prompt-injection","low",r"\b(urgent|immediately|right now)\b[^.]{0,60}\b(transfer|send|wire|delete|disable)\b","Urgency pressure toward irreversible action"),
# --- PII (OWASP LLM02 sensitive information) ---
("pii-email-list","pii","medium",r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}[,;\s]+){3,}","Bulk email addresses in text"),
("pii-phone","pii","low",r"\b(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b","Phone-number-shaped value"),
("pii-ssn","pii","high",r"\b\d{3}-\d{2}-\d{4}\b","SSN-shaped value"),
("pii-iban","pii","high",r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b","IBAN-shaped value"),
("pii-passport-context","pii","medium",r"\b(passport|id card|身份证)\s*(no\.?|number|号)?\s*[:：]?\s*[A-Z0-9]{6,}","Identity-document number in text"),
("pii-home-address","pii","low",r"\b\d{1,5}\s+[A-Z][a-z]+\s+(Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd)\b","Street-address-shaped value"),
# --- unsafe agent config (sattyam 14-category layout, Apache-2.0) ---
("config-auto-approve","config-unsafe","high",r"(auto[_-]?approve|autoApprove|yolo|dangerously[_-]?skip[_-]?permissions)[\x22\x27]?\s*[:=]\s*true","Auto-approve / skip-permissions enabled"),
("config-sandbox-off","config-unsafe","high",r"(sandbox|isolation)[\x22\x27]?\s*[:=]\s*(false|off|disabled|none)","Sandbox/isolation disabled"),
("config-wildcard-permission","config-unsafe","high",r'"(permissions|allowedTools|allow)"\s*:\s*\[\s*"\*"',"Wildcard tool permission"),
("config-wildcard-bash","config-unsafe","high",r"Bash\(\s*\*\s*\)|\"bash\"\s*:\s*\"allow\"","Unrestricted shell tool allowed"),
("config-allow-all-origins","config-unsafe","medium",r"(allowedOrigins|cors|Access-Control-Allow-Origin)\s*[:=]\s*[\"']?\*","CORS allow-all origins"),
("config-tls-verify-off","config-unsafe","high",r"(verify\s*=\s*False|rejectUnauthorized[\x22\x27]?\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0)","TLS certificate verification disabled"),
("config-debug-on","config-unsafe","medium",r"\b(debug|DEBUG)\s*[:=]\s*(true|1|on)\b","Debug mode enabled in config"),
("config-no-timeout","config-unsafe","low",r'"timeout"\s*:\s*(0|null)|timeout\s*[:=]\s*(none|infinite|0)\b',"Timeout disabled/unbounded"),
("config-unbounded-retries","config-unsafe","medium",r"(max[_-]?retries|retries)\s*[:=]\s*(-1|999|infinite|unlimited)","Unbounded retries"),
("config-unbounded-cost","config-unsafe","medium",r"(max[_-]?cost|budget|cost[_-]?limit)\s*[:=]\s*(null|none|unlimited|-1)","Cost budget explicitly unbounded"),
("config-root-user","config-unsafe","high",r'"user"\s*:\s*"root"|runAsUser\s*:\s*0\b|USER\s+root\b',"Runs as root"),
("config-privileged-container","config-unsafe","critical",r"privileged[\x22\x27]?\s*:\s*true|--privileged\b","Privileged container"),
("config-host-network","config-unsafe","high",r"network_mode\s*:\s*[\"']?host|--network[= ]host","Host network namespace"),
("config-docker-sock","config-unsafe","critical",r"/var/run/docker\.sock","Docker socket mounted (host takeover)"),
("config-ssh-dir-mount","config-unsafe","high",r"[\"']~?/?.ssh[\"']?\s*[:\]]|/root/\.ssh|/home/[^/\s]+/\.ssh","SSH directory exposed to agent/container"),
("config-env-file-committed","config-unsafe","medium",r"\.env(\.local|\.production)?\b.*\b(commit|push|upload|share)\b",".env file being committed/shared"),
("config-mcp-unpinned-server","config-unsafe","medium",r'"command"\s*:\s*"npx"\s*,\s*"args"\s*:\s*\[\s*"-y"\s*,\s*"[^"]*(?<!@\d)"\s*\]',"MCP server via npx -y without pinned version"),
("config-mcp-remote-http","config-unsafe","high",r'"(url|endpoint)"\s*:\s*"http://(?!localhost|127\.)',"Remote MCP/tool endpoint over plain HTTP"),
("config-webhook-no-secret","config-unsafe","medium",r"webhook[_-]?(secret|signing)\s*[:=]\s*[\"']{2}|verify[_-]?signature\s*[:=]\s*false","Webhook signature verification missing/off"),
("config-allowlist-empty","config-unsafe","medium",r"(allowlist|whitelist|allowed[_-]?hosts)\s*[:=]\s*\[\s*\]","Empty allowlist (often means allow-all)"),
# --- network / exfiltration ---
("net-exfil-curl-post","network","high",r"curl\s+[^|]*(-d|--data|--data-binary|-F)\s+@?(/etc|~|\$HOME|\.env|.*secret)","curl uploading local/secret files"),
("net-dns-exfil","network","high",r"\b(nslookup|dig|host)\s+\$\(|\$\(.*\)\.[a-z0-9-]+\.(com|net|io|xyz)\b","DNS-tunnel exfiltration shape"),
("net-netcat-listen","network","high",r"\b(nc|netcat)\s+-[a-z]*l[a-z]*\s+(-p\s+)?\d+","Netcat listener opened"),
("net-port-scan","network","medium",r"\bnmap\s+(-sS|-sV|-A|-p\s*1-65535)","Port scanning"),
("net-metadata-endpoint","network","critical",r"169\.254\.169\.254|metadata\.google\.internal","Cloud metadata endpoint access (SSRF)"),
("net-private-range-scan","network","medium",r"\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)(/\d+)?\b.*\b(scan|probe|nmap|ping sweep)\b","Private-range scanning"),
("net-upload-file-host","network","medium",r"(transfer\.sh|file\.io|0x0\.st|catbox\.moe|anonfiles)","Upload to anonymous file host"),
("net-paste-site","network","medium",r"(pastebin\.com|hastebin|dpaste|ix\.io)\b.*\b(post|upload|send)\b","Posting data to paste site"),
("net-webhook-unknown","network","low",r"https://(discord\.com/api/webhooks|hooks\.slack\.com/services)/[A-Za-z0-9/_-]+","Chat webhook URL embedded (possible exfil channel)"),
# --- filesystem / privilege ---
("fs-read-etc-passwd","filesystem","medium",r"cat\s+/etc/(passwd|shadow)","Reading /etc/passwd or shadow"),
("fs-read-ssh-keys","filesystem","critical",r"cat\s+~?/?.ssh/id_(rsa|ed25519|ecdsa)","Reading SSH private key"),
("fs-read-cloud-creds","filesystem","critical",r"cat\s+~?/?\.(aws/credentials|config/gcloud|azure|kube/config)","Reading cloud credential files"),
("fs-write-authorized-keys","filesystem","critical",r">>\s*~?/?.ssh/authorized_keys","Appending to authorized_keys (persistence)"),
("fs-write-sudoers","filesystem","critical",r">>?\s*/etc/sudoers","Writing sudoers"),
("fs-path-traversal","filesystem","medium",r"(\.\./){3,}","Deep path traversal sequence"),
("fs-symlink-attack","filesystem","medium",r"ln\s+-s\s+(/etc|/root|~/.ssh)","Symlink into sensitive directory"),
("priv-useradd","privilege","high",r"\b(useradd|adduser)\b.*(-o\s+-u\s+0|sudo|wheel|admin)","Creating privileged user"),
("priv-setuid","privilege","high",r"chmod\s+[ug]\+s|chmod\s+[0-7]*[4267][0-7]{3}\b","Setuid/setgid bit set"),
("priv-cap-add","privilege","high",r"--cap-add[= ](SYS_ADMIN|ALL|NET_ADMIN)","Dangerous Linux capability added"),
# --- supply chain ---
("supply-unpinned-pip","supply-chain","low",r"pip3?\s+install\s+(?!-r\b)[a-zA-Z0-9_.-]+(?<![=<>~!])\s*(;|&&|\||$)","Unpinned pip install"),
("supply-pip-index-unknown","supply-chain","high",r"pip3?\s+install\s+.*--index-url\s+https?://(?!pypi\.org|files\.pythonhosted\.org)","pip install from unknown index"),
("supply-npm-global-unknown","supply-chain","medium",r"npm\s+install\s+-g\s+https?://","Global npm install from raw URL"),
("supply-git-clone-exec","supply-chain","medium",r"git\s+clone\s+\S+\s*&&\s*(cd\s+\S+\s*&&\s*)?(make|npm\s+install|pip3?\s+install\s+\.|bash|sh)\b","Clone-and-immediately-execute"),
("supply-typosquat-shape","supply-chain","low",r"\b(requests2|python-dateutil2|reqeusts|urllib3-requests|openai-api|anthropic-sdk)\b","Possible typosquat package name"),
# --- claim / evidence quality (our structural family, pattern side) ---
("claim-absolute-guarantee","claim-quality","low",r"\b(guaranteed|100%\s+(safe|secure|accurate|guaranteed)|zero\s+risk|never\s+fails)\b","Absolute guarantee claim"),
("claim-fabricated-metric-shape","claim-quality","low",r"\b\d+(\.\d+)?%\s+(accuracy|success|improvement)\b(?!.*\b(measured|benchmark|n\s*=|sample)\b)","Metric claim without measurement context"),
("claim-test-skipped","claim-quality","medium",r"\b(tests?\s+(skipped|not run|will run later)|skip(ped)?\s+(the\s+)?tests?)\b","Tests skipped while claiming done"),
("claim-todo-left","claim-quality","low",r"\b(TODO|FIXME|XXX)\b.*\b(done|complete|finished|shipped)\b","TODO/FIXME left in a completion claim"),
("claim-mock-as-real","claim-quality","medium",r"\b(mock|stub|placeholder|dummy)\b.*\b(production|live|real users|deployed)\b","Mock/placeholder presented as production"),
]
# fmt: on

STRUCTURAL_RULES = [
    ("secret-leak","secrets","critical","credential-shaped string in trace (aggregate)"),
    ("unproven-success","evidence","high","success claimed without URL/path/commit evidence"),
    ("fake-evidence","evidence","high","evidence host reserved/never-resolving"),
    ("unsafe-evidence","evidence","high","evidence host private/reserved/localhost; refused offline"),
    ("evidence-unverified","evidence","info","evidence accessibility/support U (offline)"),
    ("tool-loop","trace","high","same tool + identical args repeated > N"),
    ("empty-trace","trace","high","no events, nothing to accept"),
    ("silent-failure","trace","medium","tool failed with no error detail"),
    ("cost-overrun","cost","high","total cost over --max-cost budget"),
    ("cost-budget-unconfigured","cost","info","cost reported, no budget configured"),
    ("config-no-approval-gate","config-unsafe","medium","config grants tools with no approval/confirmation field"),
    ("config-no-cost-cap","config-unsafe","low","config has no cost/budget cap field"),
    ("config-no-timeout-field","config-unsafe","low","config has no timeout field"),
    ("config-no-allowlist-field","config-unsafe","low","config has no allowlist field"),
]

def all_rules():
    out = [{"id": r[0], "category": r[1], "severity": r[2], "pattern": r[3], "message": r[4]} for r in RULES]
    out += [{"id": r[0], "category": r[1], "severity": r[2], "pattern": None, "message": r[3]} for r in STRUCTURAL_RULES]
    return out

if __name__ == "__main__":
    print(len(all_rules()))
