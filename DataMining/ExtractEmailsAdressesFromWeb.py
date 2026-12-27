#!/usr/bin/env python3

import re
import sys
from typing import Set
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def decode_cfemail(hex_str: str) -> str:
    data = bytes.fromhex(hex_str.strip())
    key = data[0]
    return "".join(chr(b ^ key) for b in data[1:])

def scan_html(html: str) -> Set[str]:
    found = set()
    soup = BeautifulSoup(html, "html.parser")
    for el in soup.select("[data-cfemail]"):
        try:
            found.add(decode_cfemail(el["data-cfemail"]))
        except Exception:
            pass
    text = soup.get_text(" ") + " " + html
    for match in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text):
        found.add(match)
    return found

start_url = sys.argv[1]
base_host = urlparse(start_url).netloc
visited, queue, all_emails = set(), [start_url], set()

while queue and len(visited) < 50:
    url = queue.pop(0)
    if url in visited:
        continue
    visited.add(url)
    try:
        r = requests.get(url, timeout=5, verify=False)
    except Exception:
        continue
    all_emails.update(scan_html(r.text))
    soup = BeautifulSoup(r.text, "html.parser")
    for a in soup.find_all("a", href=True):
        nxt = urljoin(url, a["href"]).split("#")[0]
        if urlparse(nxt).netloc == base_host and nxt not in visited:
            queue.append(nxt)

for email in sorted(all_emails):
    print(email)