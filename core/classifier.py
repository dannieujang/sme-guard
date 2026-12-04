import re
from urllib.parse import unquote

# Compiled regex rules ordered from highest severity to lowest
RULES = [
    {
        "category": "SQL Injection",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(\b(union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table|or\s+1=1|'--|\bsleep\(\d+\)|benchmark\())",
            re.IGNORECASE,
        ),
        "summary": "Attempted to manipulate database queries to extract or tamper with data.",
    },
    {
        "category": "Cross-Site Scripting (XSS)",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(<script\b|javascript:|onerror\s*=|onload\s*=|alert\s*\(|document\.cookie)",
            re.IGNORECASE,
        ),
        "summary": "Attempted to inject malicious browser scripts to hijack user sessions.",
    },
    {
        "category": "Malware / Code Injection",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(php://input|eval\(|base64_decode|cmd=|exec\(|/bin/sh|wget\s+http|curl\s+http|\.\./\.\./)",
            re.IGNORECASE,
        ),
        "summary": "Attempted remote code execution or directory traversal to take over the server.",
    },
    {
        "category": "Brute Force",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(/wp-login\.php|/xmlrpc\.php|/login|/signin|/auth)",
            re.IGNORECASE,
        ),
        "method_filter": "POST",
        "summary": "Automated login attempt guessing usernames and passwords.",
    },
    {
        "category": "Admin Probe",
        "severity": "MEDIUM",
        "pattern": re.compile(
            r"(/wp-admin|/admin|/administrator|/phpmyadmin|/cpanel|/manager/html)",
            re.IGNORECASE,
        ),
        "summary": "Scanned for exposed administrative control panels.",
    },
    {
        "category": "Sensitive File Probe",
        "severity": "MEDIUM",
        "pattern": re.compile(
            r"(/\.env|/\.git|/config\.php|/wp-config|/backup|/\.aws|/id_rsa|\.sql$|\.bak$)",
            re.IGNORECASE,
        ),
        "summary": "Probed for exposed configuration files, API keys, or database backups.",
    },
    {
        "category": "Plugin / CMS Probe",
        "severity": "LOW",
        "pattern": re.compile(
            r"(/wp-content/plugins|/wp-includes|/wp-json/wp/v2/users|/vendor/phpunit)",
            re.IGNORECASE,
        ),
        "summary": "Checked for outdated WordPress plugins or known CMS vulnerabilities.",
    },
]

SCANNER_AGENTS = re.compile(
    r"(sqlmap|nikto|wpscan|nuclei|masscan|nmap|gobuster|dirbuster|zgrab|python-requests|curl)",
    re.IGNORECASE,
)


def classify_request(method: str, path: str, query_string: str = "", payload: str = "", user_agent: str = "") -> dict:
    """Inspect decoded URL, query, POST payload, and User-Agent to classify the attack."""
    # URL-decode inputs so encoded attacks like %3Cscript%3E are caught
    decoded_target = unquote(f"{path} {query_string} {payload}")

    for rule in RULES:
        if "method_filter" in rule and method.upper() != rule["method_filter"]:
            continue
        if rule["pattern"].search(decoded_target):
            return {
                "category": rule["category"],
                "severity": rule["severity"],
                "summary": rule["summary"],
            }

    # Check if a known automated scanner hit a general path
    if SCANNER_AGENTS.search(user_agent):
        return {
            "category": "Reconnaissance",
            "severity": "LOW",
            "summary": f"Automated vulnerability scanner ({user_agent[:30]}) mapped site endpoints.",
        }

    return {
        "category": "Reconnaissance",
        "severity": "LOW",
        "summary": "Automated bot probed an unmapped URL to check what software the site runs.",
    }