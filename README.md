# Phishing URL Detection Tool

A Python-based CLI tool that detects phishing URLs using multiple analysis techniques.

## Features
- SSL Certificate validation
- WHOIS domain age lookup
- URL pattern analysis
- Final verdict with scoring system

## Installation
pip install python-whois --break-system-packages

## Usage
python3 phish_dectector.py

## Sample Output
Enter URL to check: http://paypal-login-verify.tk
=============================================
PHISHING DETECTOR REPORT
=============================================
SSL Certificate: INVALID or MISSING
Domain Age: could not fetch -- SUSPICIOUS
URL Pattern Score: 5
Suspicious: login, verify, paypal, .tk
=============================================
FINAL VERDICT: LIKELY PHISHING!
=============================================

## Tools Used
- Python 3
- ssl, socket, whois, urllib
