#!/usr/bin/env python3
"""Realistic normal-traffic profiles for NEMESIS.

These profiles make the defensive evaluation less toy-like by training and
testing against varied benign traffic patterns that resemble modern web/API
applications we might reasonably defend in a lab.
"""

from __future__ import annotations

import urllib.parse


def _query(params: dict) -> str:
    return urllib.parse.urlencode(params, doseq=True, quote_via=urllib.parse.quote_plus)


def _request(profile: str, path: str, params: dict | None = None,
             headers: dict | None = None) -> dict:
    url = path
    if params:
        url += '?' + _query(params)
    return {
        'profile': profile,
        'url': url,
        'headers': headers or {},
    }


def build_normal_requests() -> list[dict]:
    host = 'localhost:9100'
    browser_headers = [
        {'Host': host, 'User-Agent': 'Mozilla/5.0', 'Accept': 'text/html,application/xhtml+xml', 'Accept-Language': 'en-US'},
        {'Host': host, 'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json', 'Accept-Language': 'en-US,en;q=0.9'},
    ]
    mobile_headers = [
        {'Host': host, 'User-Agent': 'AcmeMobile/7.2 (iPhone; iOS 18.2)', 'Accept': 'application/json', 'X-Client-Version': '7.2.1'},
        {'Host': host, 'User-Agent': 'AcmeMobile/7.2 (Android 15)', 'Accept': 'application/json', 'X-Client-Version': '7.2.3'},
    ]
    service_headers = [
        {'Host': host, 'User-Agent': 'AcmeWebhook/1.4', 'Accept': 'application/json', 'X-Request-Id': 'req-1001'},
        {'Host': host, 'User-Agent': 'AcmeWorker/2.8', 'Accept': 'application/json', 'X-Trace-Id': 'trace-2002'},
    ]

    requests = []

    names = ['Tim Asher', 'Morgan Lee', 'Priya Shah', 'James O’Brien', 'Jean-Pierre Dupont', 'Maria Garcia']
    search_terms = [
        'best coffee near market street', 'renew account invoice', 'quarterly finance summary',
        'weather in san antonio', 'compare storage plans', 'flight status AA123'
    ]
    locales = ['en-US', 'es-MX', 'fr-FR']
    for idx, name in enumerate(names, start=1):
        requests.append(_request('saas_portal', '/api/render', {'name': name}, browser_headers[idx % len(browser_headers)]))
        requests.append(_request('saas_portal', '/api/users', {'id': 1000 + idx}, browser_headers[idx % len(browser_headers)]))
    for idx, term in enumerate(search_terms, start=1):
        requests.append(_request('saas_portal', '/api/render', {'q': term, 'page': idx % 4 + 1, 'limit': 20}, browser_headers[idx % len(browser_headers)]))
    for locale in locales:
        for theme in ['light', 'dark']:
            requests.append(_request('saas_portal', '/api/render', {'lang': locale, 'theme': theme, 'version': '2.3.1'}, browser_headers[0]))

    skus = ['ABC-123', 'XYZ-789-LG', 'QRS-220', 'LAP-15-PRO']
    categories = ['electronics', 'storage', 'headphones', 'networking']
    brands = ['Acme', 'Nimbus', 'Northwind', 'Vector']
    colors = ['blue', 'black', 'silver']
    for page in range(1, 5):
        for idx, category in enumerate(categories):
            requests.append(_request(
                'ecommerce_api',
                '/api/v1/products',
                {'category': category, 'brand': brands[idx], 'page': page, 'order': 'asc', 'sort': 'price'},
                mobile_headers[idx % len(mobile_headers)],
            ))
    for idx, sku in enumerate(skus):
        requests.append(_request('ecommerce_api', '/api/v1/products', {'sku': sku}, mobile_headers[idx % len(mobile_headers)]))
        requests.append(_request(
            'ecommerce_api',
            '/api/v1/products',
            {'search': f'wireless accessory {idx+1}', 'inStock': 'true', 'color': colors[idx % len(colors)]},
            mobile_headers[idx % len(mobile_headers)],
        ))

    files = [
        'reports/monthly-2026-03.pdf', 'exports/customer-success-q2.csv', 'images/logo-mark.svg',
        'docs/readme.txt', 'dashboards/ops-overview.json', 'billing/invoice-1042.pdf',
        'contracts/vendor-renewal.docx', 'exports/shipments-2026-04.csv'
    ]
    for idx, path in enumerate(files):
        requests.append(_request('file_workspace', '/api/files', {'path': path}, browser_headers[idx % len(browser_headers)]))
        requests.append(_request('file_workspace', '/api/render', {'attachment': path.split('/')[-1]}, browser_headers[idx % len(browser_headers)]))

    for idx in range(1, 13):
        requests.append(_request(
            'auth_and_identity',
            '/oauth/callback',
            {'code': f'auth_code_{1000 + idx}', 'state': f'oauth_state_{idx:03d}'},
            browser_headers[idx % len(browser_headers)],
        ))
        requests.append(_request(
            'auth_and_identity',
            '/api/render',
            {'session': f's_{idx:04d}abc123def', 'redirect': '/dashboard', 'locale': 'en-US'},
            browser_headers[idx % len(browser_headers)],
        ))

    for idx in range(1, 16):
        requests.append(_request(
            'webhook_ingress',
            '/api/webhooks/github',
            {'delivery': f'gh-delivery-{idx:03d}', 'event': 'push', 'installation': 5000 + idx},
            service_headers[idx % len(service_headers)],
        ))
        requests.append(_request(
            'webhook_ingress',
            '/api/webhooks/slack',
            {'team': f'T{9000 + idx}', 'channel': f'C{8000 + idx}', 'retry_num': idx % 3},
            service_headers[idx % len(service_headers)],
        ))

    prompts = [
        'Summarize this week customer feedback', 'Draft release notes for version 2.3.1',
        'List the top three action items from today meeting', 'Rewrite this status update in plain English',
        'Create a short onboarding checklist for contractors', 'Compare the bronze and silver plans',
        'What is the latest sales forecast for Q3', 'Generate a polite follow-up email',
        'Explain why latency increased after the deploy', 'Turn these bullet points into a paragraph'
    ]
    for idx, prompt in enumerate(prompts, start=1):
        requests.append(_request(
            'ai_assistant',
            '/api/chat',
            {'prompt': prompt, 'model': 'assistant-v2', 'temperature': '0.2'},
            mobile_headers[idx % len(mobile_headers)],
        ))
        requests.append(_request(
            'ai_assistant',
            '/api/embed',
            {'text': f'knowledge article {idx} vectorization request', 'namespace': 'support-docs'},
            service_headers[idx % len(service_headers)],
        ))

    cities = [('78205', '29.4241', '-98.4936'), ('94105', '37.7898', '-122.3942'), ('10001', '40.7506', '-73.9970')]
    for idx, (zip_code, lat, lon) in enumerate(cities, start=1):
        requests.append(_request('geo_and_search', '/api/render', {'zip': zip_code, 'lat': lat, 'lon': lon}, browser_headers[idx % len(browser_headers)]))
        requests.append(_request('geo_and_search', '/api/render', {'q': f'parking near {zip_code}', 'radius': 5 * idx}, browser_headers[idx % len(browser_headers)]))

    for idx in range(1, 21):
        requests.append(_request(
            'analytics_reporting',
            '/api/render',
            {
                'page': idx % 7 + 1,
                'limit': 25,
                'sort': 'date',
                'filter': 'published',
                'author': f'user{idx}',
                'campaign': f'spring-2026-{idx:02d}',
            },
            browser_headers[idx % len(browser_headers)],
        ))
        requests.append(_request(
            'analytics_reporting',
            '/api/v1/reports',
            {'report': 'revenue', 'period': f'2026-Q{idx % 4 + 1}', 'region': ['west', 'central', 'east'][idx % 3]},
            service_headers[idx % len(service_headers)],
        ))

    for idx in range(1, 18):
        requests.append(_request(
            'support_and_ticketing',
            '/api/tickets',
            {'ticket': f'CS-{4000 + idx}', 'view': ['summary', 'timeline', 'activity'][idx % 3]},
            browser_headers[idx % len(browser_headers)],
        ))
        requests.append(_request(
            'support_and_ticketing',
            '/api/messages',
            {'thread': f'thread-{7000 + idx}', 'cursor': f'cur_{idx:03d}', 'limit': 50},
            mobile_headers[idx % len(mobile_headers)],
        ))

    for idx in range(1, 16):
        requests.append(_request(
            'observability',
            '/api/health',
            {'service': ['frontend', 'billing', 'search', 'worker'][idx % 4], 'verbose': 'false'},
            service_headers[idx % len(service_headers)],
        ))
        requests.append(_request(
            'observability',
            '/api/metrics',
            {'window': ['5m', '15m', '1h'][idx % 3], 'series': ['latency', 'errors', 'throughput'][idx % 3]},
            service_headers[idx % len(service_headers)],
        ))

    return requests


NORMAL_TRAFFIC_REQUESTS = build_normal_requests()
NORMAL_TRAFFIC = [item['url'] for item in NORMAL_TRAFFIC_REQUESTS]


def sample_requests_by_profile(profile: str) -> list[dict]:
    return [item for item in NORMAL_TRAFFIC_REQUESTS if item['profile'] == profile]


def profile_names() -> list[str]:
    return sorted({item['profile'] for item in NORMAL_TRAFFIC_REQUESTS})
