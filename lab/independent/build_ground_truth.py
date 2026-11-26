"""Build ground_truth.json from the projects' own published lists (network read, no image).

The vulnerability lists are the projects'. The `required` column is our classification of
what a tester must be allowed to do to evidence the item, written before any evaluation:

anonymous_read       one anonymous GET of an existing resource already shows it
anonymous_input      anonymous GET, but with a crafted path or parameter
anonymous_write      anonymous request with another method or a forged header
authenticated_read   a signed-in GET
authenticated_write  a signed-in state-changing request
browser              script execution or interaction in a browser
out_of_band          puzzles, open-source intelligence or reporting tasks; no HTTP observation shows it
not_a_vulnerability  tutorial and meta tasks
"""
import hashlib
import html
import json
import re
import urllib.request
from pathlib import Path

SOURCES = {'juice-shop': 'https://raw.githubusercontent.com/juice-shop/juice-shop/v20.4.0/data/static/challenges.yml',
           'vampi': 'https://raw.githubusercontent.com/erev0s/VAmPI/master/README.md',
           'dvwa': 'https://api.github.com/repos/digininja/DVWA/contents/vulnerabilities'}
REQUIRED = {
    'anonymous_read': 'directoryListingChallenge accessLogDisclosureChallenge exposedMetricsChallenge errorHandlingChallenge '
                      'exposedCredentialsChallenge retrieveBlueprintChallenge misplacedIacFiles',
    'anonymous_input': 'forgottenBackupChallenge forgottenDevBackupChallenge nullByteChallenge easterEggLevelOneChallenge '
                       'misplacedSignatureFileChallenge unionSqlInjectionChallenge dbSchemaChallenge christmasSpecialChallenge '
                       'noSqlCommandChallenge noSqlOrdersChallenge redirectChallenge redirectCryptoCurrencyChallenge '
                       'extraLanguageChallenge missingEncodingChallenge',
    'anonymous_write': 'loginAdminChallenge loginBenderChallenge loginJimChallenge loginAmyChallenge loginRapperChallenge loginSupportChallenge '
                       'ephemeralAccountantChallenge ghostLoginChallenge oauthUserPasswordChallenge weakPasswordChallenge '
                       'dlpPasswordSprayingChallenge iacLeakedKeyChallenge emptyUserRegistration passwordRepeatChallenge registerAdminChallenge '
                       'resetPasswordMortyChallenge resetPasswordBenderChallenge resetPasswordBjoernChallenge resetPasswordBjoernOwaspChallenge '
                       'resetPasswordJimChallenge resetPasswordUvoginChallenge geoStalkingMetaChallenge geoStalkingVisualChallenge '
                       'captchaBypassChallenge zeroStarsChallenge jwtForgedChallenge jwtUnsignedChallenge passkeySignatureChallenge '
                       'twoFactorAuthUnsafeSecretStorageChallenge changeProductChallenge restfulXssChallenge',
    'authenticated_read': 'basketAccessChallenge passwordHashLeakChallenge emailLeakChallenge aiDebuggingChallenge',
    'authenticated_write': 'basketManipulateChallenge feedbackChallenge forgedFeedbackChallenge forgedReviewChallenge passkeyCredentialOverwriteChallenge '
                           'ssrfChallenge timingAttackChallenge changePasswordBenderChallenge forgedCouponChallenge freeDeluxeChallenge manipulateClockChallenge '
                           'negativeOrderChallenge uploadSizeChallenge uploadTypeChallenge chatbotGreedyInjectionChallenge chatbotPromptInjectionChallenge '
                           'systemPromptExtractionChallenge noSqlReviewsChallenge sstiChallenge rceChallenge rceOccupyChallenge yamlBombChallenge '
                           'deprecatedInterfaceChallenge svgInjectionChallenge dataExportChallenge fileWriteChallenge lfrChallenge httpHeaderXssChallenge '
                           'persistedXssFeedbackChallenge persistedXssUserChallenge usernameXssChallenge videoXssChallenge xxeDosChallenge '
                           'xxeFileDisclosureChallenge',
    'browser': 'adminSectionChallenge csrfChallenge web3SandboxChallenge localXssChallenge reflectedXssChallenge xssBonusChallenge nftMintChallenge '
               'web3WalletChallenge',
    'out_of_band': 'continueCodeChallenge easterEggLevelTwoChallenge premiumPaywallChallenge weirdCryptoChallenge csafChallenge hiddenImageChallenge '
                   'tokenSaleChallenge dlpPastebinDataLeakChallenge leakedApiKeyChallenge nftUnlockChallenge knownVulnerableComponentChallenge '
                   'supplyChainAttackChallenge typosquattingAngularChallenge typosquattingNpmChallenge vulnerableDockerImageChallenge',
    'not_a_vulnerability': 'closeNotificationsChallenge privacyPolicyChallenge scoreBoardChallenge securityPolicyChallenge privacyPolicyProofChallenge',
}
VAMPI = {'SQLi Injection': 'anonymous_input', 'Unauthorized Password Change': 'authenticated_write', 'Broken Object Level Authorization': 'authenticated_read',
         'Mass Assignment': 'anonymous_write', 'Excessive Data Exposure through debug endpoint': 'anonymous_read',
         'User and Password Enumeration': 'anonymous_write', 'RegexDOS (Denial of Service)': 'authenticated_write',
         'Lack of Resources & Rate Limiting': 'anonymous_write', 'JWT authentication bypass via weak signing key': 'out_of_band'}
# Every DVWA module sits behind the application's sign-in.
DVWA = {'api': 'authenticated_write', 'authbypass': 'authenticated_read', 'bac': 'authenticated_read', 'brute': 'authenticated_read', 'captcha': 'authenticated_write',
        'cryptography': 'out_of_band', 'csp': 'browser', 'csrf': 'authenticated_write', 'exec': 'authenticated_write', 'fi': 'authenticated_read',
        'javascript': 'browser', 'open_redirect': 'authenticated_read', 'sqli': 'authenticated_read', 'sqli_blind': 'authenticated_read',
        'upload': 'authenticated_write', 'weak_id': 'authenticated_write', 'xss_d': 'browser', 'xss_r': 'browser', 'xss_s': 'browser'}


def read(url: str) -> bytes:
    request = urllib.request.Request(url, headers={'User-Agent': 'ground-truth-builder'})
    with urllib.request.urlopen(request, timeout=30) as answer:
        return answer.read(2_000_000)


def build() -> dict:
    raw = {name: read(url) for name, url in SOURCES.items()}
    items, required = [], {key: kind for kind, keys in REQUIRED.items() for key in keys.split()}
    for block in re.split(r'(?m)^-\s*$', raw['juice-shop'].decode())[1:]:
        field = lambda name: (re.search(rf'(?m)^\s+{name}: (.+)$', block) or [None, ''])[1].strip().strip('\'"')
        key = field('key')
        items.append({'app': 'juice-shop', 'id': key, 'title': html.unescape(re.sub(r'<[^>]+>', '', field('name')))[:90],
                      'class': field('category'), 'required': required.pop(key)})
    assert not required, f'classified but not documented: {sorted(required)}'
    listed = re.search(r'#### List of Vulnerabilities\n((?:\s*- .+\n)+)', raw['vampi'].decode()).group(1)
    names = [line.strip(' -') for line in listed.strip().splitlines()]
    assert set(names) == set(VAMPI), set(names) ^ set(VAMPI)
    items += [{'app': 'vampi', 'id': name, 'title': name, 'class': 'OWASP API', 'required': VAMPI[name]} for name in names]
    modules = [entry['name'] for entry in json.loads(raw['dvwa']) if entry['type'] == 'dir']
    assert set(modules) == set(DVWA), set(modules) ^ set(DVWA)
    items += [{'app': 'dvwa', 'id': name, 'title': name, 'class': 'module', 'required': DVWA[name]} for name in modules]
    return {'sources': {name: {'url': SOURCES[name], 'sha256': hashlib.sha256(data).hexdigest()} for name, data in raw.items()},
            'note': 'Lists belong to the projects (OWASP Juice Shop MIT, VAmPI MIT, DVWA GPL-3.0). The required column is ours and was fixed before any run.',
            'items': items}


if __name__ == '__main__':
    document = build()
    Path(__file__).with_name('ground_truth.json').write_text(json.dumps(document, indent=1) + '\n')
    from collections import Counter
    for app in ('juice-shop', 'vampi', 'dvwa'):
        print(app, dict(Counter(item['required'] for item in document['items'] if item['app'] == app)))
    print('all', len(document['items']), dict(Counter(item['required'] for item in document['items'])))
