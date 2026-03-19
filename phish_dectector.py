import ssl
import socket
import whois 
from datetime import datetime  
def clean_url(url):
    if not url.startswith("http"):
         url = "https://"+url
    return url
from urllib.parse import urlparse
def get_domain(url):
    parsed = urlparse(url)
    domain = parsed.netloc
    if not domain:
        domain = parsed.path
    return domain

def check_ssl(domain):
    try:
        context = ssl.create_default_context()
        conn = context.wrap_socket( 
             socket.socket(socket.AF_INET),
             server_hostname=domain
        )
        conn.settimeout(5)
        conn.connect((domain,443))
        cert = conn.getpeercert()
        print("SSL Certificate:VALID")
        return True 
    except Exception as e:
        print("SSL Certificate:INVALID or MISSING")
        return False

def check_domain_age(domain):
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        
        if isinstance(creation_date,list):
           creation_date = creation_date[0]

        age = (datetime.now() - creation_date.replace(tzinfo=None)).days
        print("Domain Age : "+ str(age) + "days old")
        if age<180:
           print("Age Warning : Domain is very new -- SUSPICIOUS")
        else:
           print("Age Warning : Domain looks fine ")
    except Exception as e:
           print("Domain Age : could not fetch -- SUSPICIOUS")

def check_url_patterns(url):
    suspicious_keywords = ["login", "verify", "secure", "account", "update",
        "banking", "confirm", "password", "signin", "webscr",
        "ebayisapi", "paypal", "free", "lucky", "winner"]
    suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq"]
    score = 0
    found = []

    for keyword in suspicious_keywords:
        if keyword in url.lower():
            score += 1
            found.append(keyword)

    for tld in suspicious_tlds:
        if url.lower().endswith(tld):
            score += 2
            found.append(tld + " (suspicious TLD)")

    if len(url) > 75:
        score += 1
        found.append("URL too long")

    if url.count(".") > 3:
        score += 1
        found.append("too many dots")

    print("URL Pattern    : Score = " + str(score))

    if found:
        print("Suspicious     : " + ", ".join(found))

    if score >= 2:
        print("Pattern Warning: URL looks SUSPICIOUS ")
    else:
        print("Pattern Warning: URL looks fine ✓")

    return score


url = input("Enter URL to check:")
url = clean_url(url)
domain = get_domain(url)

print("\n"+"="*45)
print("phishing detector report")
print("="*45)
print("URL : "+ url)
print("domain : "+ domain)
print("="*45)

ssl_result = check_ssl(domain)
check_domain_age(domain)
pattern_score = check_url_patterns(url)

print("="*45)
if not ssl_result or pattern_score >=2:
   print("Final Verdict : Likely Phishing!")
else:
   print("Final Verdict : Looks Safe")
print("="*45+"\n")
