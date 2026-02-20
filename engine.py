import re
import math
import hashlib
import requests
import datetime

# ---------------- BASIC CHECKS ----------------

def is_strong(password):
    return (
        len(password) >= 8 and
        re.search(r"[a-z]", password) and
        re.search(r"[A-Z]", password) and
        re.search(r"\d", password) and
        len(re.findall(r"[^\w\s]", password)) >= 2
    )


def calculate_entropy(password):
    return len(password) * math.log2(94)


def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest().upper()


# ---------------- BREACH CHECK ----------------

def breach_check(hashed_password):
    prefix = hashed_password[:5]
    suffix = hashed_password[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    response = requests.get(url)

    if response.status_code != 200:
        return False, 0

    hashes = (line.split(":") for line in response.text.splitlines())

    for h, count in hashes:
        if h == suffix:
            return True, int(count)

    return False, 0


# ---------------- SCORING ----------------

def strength_score(password, entropy, breached):
    score = 0

    if len(password) >= 8:
        score += 1
    if re.search(r"[a-z]", password):
        score += 1
    if re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"\d", password):
        score += 1
    if len(re.findall(r"[^\w\s]", password)) >= 2:
        score += 1

    if entropy > 50:
        score += 1
    if entropy > 70:
        score += 1

    if breached:
        score -= 2

    return score


def strength_label(score):
    if score <= 2:
        return "Weak"
    elif score <= 4:
        return "Medium"
    elif score <= 6:
        return "Strong"
    else:
        return "Very Strong"


def risk_level(breached, entropy):
    if breached:
        return "High Risk (Found in data breach)"
    elif entropy < 50:
        return "Moderate Risk"
    else:
        return "Low Risk"


# ---------------- MAIN ANALYZER FUNCTION ----------------

def analyze_password(password):
    length = len(password)
    entropy = calculate_entropy(password)
    hashed = hash_password(password)

    breached, breach_count = breach_check(hashed)

    score = strength_score(password, entropy, breached)
    label = strength_label(score)
    risk = risk_level(breached, entropy)
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return {
        "hash": hashed,
        "length": length,
        "entropy": round(entropy, 2),
        "breached": breached,
        "breach_count": breach_count,
        "strength_score": score,
        "strength_label": label,
        "risk_level": risk,
	"timestamp": timestamp
    }
