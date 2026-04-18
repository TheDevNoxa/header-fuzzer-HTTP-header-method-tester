# 🧪 header-fuzzer

Testeur de headers HTTP et de méthodes — projet éducatif réalisé dans le cadre du Bac Pro CIEL.

## Fonctionnalités

- Détection des méthodes HTTP autorisées (GET, PUT, DELETE, TRACE…)
- Fuite d'informations dans les headers (Server, X-Powered-By, version…)
- Test de mauvaise configuration CORS (wildcard, null origin, reflected origin)
- Clickjacking (X-Frame-Options / CSP frame-ancestors)
- MIME sniffing (X-Content-Type-Options)

## Installation

```bash
git clone https://github.com/thedevnoxa/header-fuzzer
cd header-fuzzer
# Aucune dépendance externe
```

## Utilisation

```bash
python3 header_fuzzer.py -u https://example.com
python3 header_fuzzer.py -u https://example.com --no-methods
```

## Exemple de sortie

```
=================================================================
  HEADER FUZZ RESULTS — https://example.com
=================================================================
  [HIGH    ] CORS                   Reflected Origin: null → null
  [MEDIUM  ] HTTP Methods           TRACE method allowed
  [MEDIUM  ] Info Disclosure        X-Powered-By: PHP/7.4.3
  [MEDIUM  ] Clickjacking           No X-Frame-Options or CSP frame-ancestors
  [LOW     ] MIME Sniffing          X-Content-Type-Options not set
=================================================================
```

## Stack

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)

---
*Projet réalisé par [Noxa](https://github.com/thedevnoxa) — Bac Pro CIEL*
