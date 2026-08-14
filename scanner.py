from urllib.parse import urlparse
import requests

CHECKS={
 'Content-Security-Policy':'high','Strict-Transport-Security':'medium','X-Content-Type-Options':'low','Referrer-Policy':'low','Permissions-Policy':'low'
}

def scan(url, timeout=10):
    u=urlparse(url)
    if u.scheme not in {'http','https'} or not u.netloc: raise ValueError('Target must be a full http(s) URL')
    r=requests.get(url, timeout=timeout, allow_redirects=True, headers={'User-Agent':'SecurityPortfolioScanner/1.0'})
    h={k.lower():v for k,v in r.headers.items()}
    findings=[]
    for header,sev in CHECKS.items():
        if header.lower() not in h: findings.append({'rule':'HDR-'+header.upper().replace('-','_'),'severity':sev,'title':f'Missing {header}'})
    if u.scheme=='http': findings.append({'rule':'TLS-001','severity':'medium','title':'HTTP target is not encrypted'})
    return {'target':url,'final_url':r.url,'status':r.status_code,'content_type':r.headers.get('Content-Type'),'server':r.headers.get('Server'),'findings':findings}

if __name__=='__main__':
    import argparse, json
    p=argparse.ArgumentParser(); p.add_argument('url'); p.add_argument('--json',action='store_true'); a=p.parse_args()
    out=scan(a.url); print(json.dumps(out,indent=2) if a.json else '\n'.join([f"{x['severity'].upper():8} {x['title']}" for x in out['findings']]) or 'No findings')
